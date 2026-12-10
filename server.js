'use strict';

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');
const crypto = require('crypto');

const REQUIRED = [
  'FIREBASE_DATABASE_URL',
  'FIREBASE_SERVICE_ACCOUNT_JSON',
  'PUBLIC_BASE_URL',
  'RAZORPAY_KEY_ID',
  'RAZORPAY_KEY_SECRET',
  'RAZORPAYX_KEY_ID',
  'RAZORPAYX_KEY_SECRET',
  'RAZORPAYX_ACCOUNT_NUMBER',
  'RAZORPAYX_WEBHOOK_SECRET',
  'RAZORPAY_WEBHOOK_SECRET'
];

for (const key of REQUIRED) {
  if (!process.env[key]) {
    throw new Error(`Missing environment variable: ${key}`);
  }
}

const serviceAccount = JSON.parse(
  process.env.FIREBASE_SERVICE_ACCOUNT_JSON
);

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  databaseURL: process.env.FIREBASE_DATABASE_URL
});

const db = admin.database();
const app = express();

app.disable('x-powered-by');

app.set(
  'trust proxy',
  process.env.TRUST_PROXY === 'true' ? 1 : false
);

const allowedOrigins = (process.env.FRONTEND_ORIGINS || '')
  .split(',')
  .map(x => x.trim())
  .filter(Boolean);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()'
  );
  next();
});

app.use(cors({
  origin(origin, cb) {
    if (!origin || allowedOrigins.includes(origin)) {
      return cb(null, true);
    }

    return cb(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'Idempotency-Key',
    'X-Razorpay-Signature'
  ],
  credentials: false,
  maxAge: 600
}));

// Raw body is required for Razorpay webhook signature verification.
app.use(express.json({
  limit: '50kb',
  strict: true,
  verify: (req, res, buf) => {
    req.rawBody = Buffer.from(buf);
  }
}));

app.use(express.urlencoded({
  extended: false,
  limit: '20kb',
  parameterLimit: 50
}));

app.use('/api/', rateLimit({
  windowMs: 60000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false
}));

// ============================================
// CONFIGURATION
// ============================================

const GST_RATE = 0.025;

const RZP_API = 'https://api.razorpay.com/v1';

const money = n => Number(Number(n).toFixed(2));

const apiError = (res, status, message) => {
  return res.status(status).json({
    success: false,
    status: 'error',
    message
  });
};

const safeText = (v, max = 120) => {
  return String(v || '').trim().slice(0, max);
};

// ============================================
// FIREBASE AUTHENTICATION
// ============================================

async function authenticate(req, res, next) {
  try {
    const m = String(
      req.headers.authorization || ''
    ).match(/^Bearer\s+(.+)$/i);

    if (!m) {
      return apiError(res, 401, 'Login required');
    }

    req.user = await admin.auth().verifyIdToken(m[1]);

    return next();

  } catch (_) {
    return apiError(res, 401, 'Invalid login token');
  }
}

// ============================================
// ADMIN AUTHENTICATION
// ============================================

async function requireAdmin(req, res, next) {
  try {
    const snap = await db.ref('adminConfig/adminUid').get();

    if (
      !snap.exists() ||
      snap.val() !== req.user.uid
    ) {
      return apiError(res, 403, 'Admin access denied');
    }

    req.adminUid = req.user.uid;

    return next();

  } catch (_) {
    return apiError(res, 500, 'Admin verification failed');
  }
}

// ============================================
// RAZORPAY AUTHENTICATION
// ============================================

function razorpayAuth(x = false) {
  const id = x
    ? process.env.RAZORPAYX_KEY_ID
    : process.env.RAZORPAY_KEY_ID;

  const secret = x
    ? process.env.RAZORPAYX_KEY_SECRET
    : process.env.RAZORPAY_KEY_SECRET;

  return 'Basic ' +
    Buffer.from(`${id}:${secret}`).toString('base64');
}

// ============================================
// RAZORPAY API REQUEST
// ============================================

async function razorpayRequest(
  path,
  {
    method = 'GET',
    body,
    payoutIdempotency
  } = {},
  x = false
) {
  const headers = {
    Authorization: razorpayAuth(x),
    'Content-Type': 'application/json'
  };

  if (payoutIdempotency) {
    headers['X-Payout-Idempotency'] = payoutIdempotency;
  }

  const response = await fetch(
    `${RZP_API}${path}`,
    {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20000)
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const err = new Error(
      data.error?.description ||
      data.error?.reason ||
      data.message ||
      `Razorpay API failed (${response.status})`
    );

    err.httpStatus = response.status;
    err.razorpay = data;

    throw err;
  }

  return data;
}

// ============================================
// SIGNATURE VERIFICATION
// ============================================

function timingSafeHexEqual(a, b) {
  if (
    typeof a !== 'string' ||
    typeof b !== 'string' ||
    a.length !== b.length
  ) {
    return false;
  }

  try {
    return crypto.timingSafeEqual(
      Buffer.from(a, 'hex'),
      Buffer.from(b, 'hex')
    );
  } catch (_) {
    return false;
  }
}

function verifyPaymentSignature(
  orderId,
  paymentId,
  signature
) {
  const expected = crypto
    .createHmac(
      'sha256',
      process.env.RAZORPAY_KEY_SECRET
    )
    .update(`${orderId}|${paymentId}`)
    .digest('hex');

  return timingSafeHexEqual(expected, signature);
}

// ============================================
// WALLET CREDIT
// ============================================

async function creditWallet(
  orderId,
  paymentId,
  order
) {
  const amountPaise = Number(
    order.amountPaise ||
    Math.round(Number(order.amount) * 100)
  );

  const payment = await razorpayRequest(
    `/payments/${encodeURIComponent(paymentId)}`
  );

  if (
    payment.order_id !== orderId ||
    payment.status !== 'captured' ||
    Number(payment.amount) !== amountPaise ||
    payment.currency !== 'INR'
  ) {
    throw new Error(
      'Payment is not captured or order amount does not match'
    );
  }

  if (
    !order.uid ||
    !Number.isInteger(amountPaise) ||
    amountPaise <= 0
  ) {
    throw new Error('Invalid order record');
  }

  const gross = money(amountPaise / 100);
  const gst = money(gross * GST_RATE);
  const credit = money(gross - gst);

  const marker = crypto
    .createHash('sha256')
    .update(orderId)
    .digest('hex');

  const userRef = db.ref(`users/${order.uid}`);

  const tx = await userRef.transaction(user => {
    if (!user) return;

    const processed =
      user.processedRazorpayOrders || {};

    if (processed[marker]) {
      return user;
    }

    const balance = Number(user.balance || 0);

    if (
      !Number.isFinite(balance) ||
      balance < 0
    ) {
      return;
    }

    user.balance = money(balance + credit);

    user.processedRazorpayOrders = {
      ...processed,
      [marker]: {
        orderId,
        paymentId,
        amount: credit,
        processedAt: Date.now()
      }
    };

    return user;
  });

  if (!tx.committed || !tx.snapshot.exists()) {
    const latest = await userRef.get();

    if (
      !latest.val()?.processedRazorpayOrders?.[marker]
    ) {
      throw new Error('Wallet credit transaction failed');
    }
  }

  const updates = {};

  updates[
    `transactions/${order.uid}/razorpay_${marker}`
  ] = {
    type: 'deposit',
    amount: credit,
    grossAmount: gross,
    gstAmount: gst,
    description:
      `Razorpay Wallet Recharge (2.5% GST: ₹${gst})`,
    timestamp: admin.database.ServerValue.TIMESTAMP,
    details: {
      orderId,
      paymentId
    }
  };

  updates[`razorpayOrders/${orderId}/status`] =
    'success';

  updates[`razorpayOrders/${orderId}/credited`] =
    true;

  updates[`razorpayOrders/${orderId}/paymentId`] =
    paymentId;

  updates[`razorpayOrders/${orderId}/gstAmount`] =
    gst;

  updates[`razorpayOrders/${orderId}/creditedAmount`] =
    credit;

  updates[`razorpayOrders/${orderId}/verifiedAt`] =
    admin.database.ServerValue.TIMESTAMP;

  await db.ref().update(updates);

  return {
    credited: true,
    amount: credit,
    gstAmount: gst
  };
}

// ============================================
// HEALTH CHECK
// ============================================

app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'Claszon Razorpay Backend',
    timestamp: new Date().toISOString()
  });
});

// ============================================
// CREATE RAZORPAY PAYMENT ORDER
// ============================================

app.post(
  '/api/payments/create-order',
  authenticate,
  async (req, res) => {
    try {
      const amount = Number(req.body.amount);

      if (
        !Number.isFinite(amount) ||
        amount < 10 ||
        amount > 1000 ||
        Math.round(amount * 100) !== amount * 100
      ) {
        return apiError(
          res,
          400,
          'Enter a valid amount between ₹10 and ₹1000'
        );
      }

      const userSnap = await db
        .ref(`users/${req.user.uid}`)
        .get();

      if (!userSnap.exists()) {
        return apiError(
          res,
          404,
          'User profile not found'
        );
      }

      const order = await razorpayRequest(
        '/orders',
        {
          method: 'POST',
          body: {
            amount: Math.round(amount * 100),
            currency: 'INR',
            receipt:
              `clz_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
            notes: {
              uid: req.user.uid,
              app: 'Claszon'
            }
          }
        }
      );

      await db.ref(
        `razorpayOrders/${order.id}`
      ).set({
        orderId: order.id,
        uid: req.user.uid,
        amount,
        amountPaise: order.amount,
        currency: order.currency,
        status: 'created',
        credited: false,
        createdAt: admin.database.ServerValue.TIMESTAMP
      });

      return res.json({
        success: true,
        order_id: order.id,
        amount: order.amount,
        currency: order.currency,
        key_id: process.env.RAZORPAY_KEY_ID,
        name: 'Claszon',
        description: 'Wallet Recharge'
      });

    } catch (e) {
      console.error(
        '[razorpay-create-order]',
        e.message
      );

      return apiError(
        res,
        502,
        'Unable to create Razorpay order. Please try again.'
      );
    }
  }
);

// ============================================
// VERIFY RAZORPAY PAYMENT
// ============================================

app.post(
  '/api/payments/verify',
  authenticate,
  async (req, res) => {
    try {
      const orderId = safeText(
        req.body.razorpay_order_id,
        80
      );

      const paymentId = safeText(
        req.body.razorpay_payment_id,
        80
      );

      const signature = safeText(
        req.body.razorpay_signature,
        200
      );

      if (
        !/^order_[A-Za-z0-9]+$/.test(orderId) ||
        !/^pay_[A-Za-z0-9]+$/.test(paymentId) ||
        !signature
      ) {
        return apiError(
          res,
          400,
          'Invalid payment response'
        );
      }

      if (
        !verifyPaymentSignature(
          orderId,
          paymentId,
          signature
        )
      ) {
        return apiError(
          res,
          400,
          'Payment signature verification failed'
        );
      }

      const orderSnap = await db
        .ref(`razorpayOrders/${orderId}`)
        .get();

      if (!orderSnap.exists()) {
        return apiError(res, 404, 'Order not found');
      }

      const order = orderSnap.val();

      if (order.uid !== req.user.uid) {
        return apiError(res, 403, 'Access denied');
      }

      if (
        order.status === 'success' &&
        order.credited === true
      ) {
        return res.json({
          success: true,
          payment_status: 'success',
          credited: true
        });
      }

      const result = await creditWallet(
        orderId,
        paymentId,
        order
      );

      return res.json({
        success: true,
        payment_status: 'success',
        ...result
      });

    } catch (e) {
      console.error('[razorpay-verify]', e.message);

      return apiError(
        res,
        502,
        'Payment verification could not be completed. Contact support before retrying.'
      );
    }
  }
);

// ============================================
// PAYMENT STATUS
// ============================================

app.get(
  '/api/payments/:orderId/status',
  authenticate,
  async (req, res) => {
    try {
      const orderId = safeText(
        req.params.orderId,
        80
      );

      const snap = await db
        .ref(`razorpayOrders/${orderId}`)
        .get();

      if (!snap.exists()) {
        return apiError(res, 404, 'Order not found');
      }

      const order = snap.val();

      if (order.uid !== req.user.uid) {
        return apiError(res, 403, 'Access denied');
      }

      if (
        order.status === 'success' &&
        order.credited
      ) {
        return res.json({
          success: true,
          payment_status: 'success',
          credited: true
        });
      }

      return res.json({
        success: true,
        payment_status:
          order.status === 'failed'
            ? 'failed'
            : 'pending',
        credited: false
      });

    } catch (e) {
      console.error('[razorpay-status]', e.message);

      return apiError(
        res,
        500,
        'Unable to check payment status'
      );
    }
  }
);

// ============================================
// UPI VALIDATION
// ============================================

function validUpi(v) {
  return /^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(v);
}

// ============================================
// REFUND WITHDRAWAL ONCE
// ============================================

async function refundWithdrawalOnce(
  withdrawalId,
  w,
  reason
) {
  const refundRef = db.ref(
    `withdrawalRefunds/${withdrawalId}`
  );

  const claim = await refundRef.transaction(
    cur => cur
      ? undefined
      : ({
          status: 'processing',
          userId: w.userId,
          amount: Number(w.requestedAmount),
          createdAt: Date.now()
        })
  );

  if (!claim.committed) {
    return false;
  }

  const uid = w.userId;
  const amount = money(w.requestedAmount);

  const wallet = await db
    .ref(`users/${uid}`)
    .transaction(user => {
      if (!user) return;

      user.winningCash = money(
        Number(user.winningCash || 0) + amount
      );

      user.balance = money(
        Number(user.balance || 0) + amount
      );

      return user;
    });

  if (!wallet.committed) {
    await refundRef.update({
      status: 'failed',
      reason: safeText(reason, 200)
    });

    return false;
  }

  await db.ref().update({
    [`withdrawals/${withdrawalId}/status`]:
      'rejected',

    [`withdrawals/${withdrawalId}/rejectionReason`]:
      safeText(reason || 'Payout failed', 200),

    [`withdrawals/${withdrawalId}/refundedAmount`]:
      amount,

    [`withdrawals/${withdrawalId}/processedAt`]:
      Date.now(),

    [`withdrawalRefunds/${withdrawalId}/status`]:
      'completed',

    [`withdrawalRefunds/${withdrawalId}/creditedAt`]:
      Date.now(),

    [`transactions/${uid}/refund_${withdrawalId}`]: {
      type: 'withdraw_refund',
      amount,
      description: 'UPI withdrawal refund',
      withdrawalId,
      timestamp: admin.database.ServerValue.TIMESTAMP
    }
  });

  return true;
}

// ============================================
// USER WITHDRAWAL REQUEST
// RAZORPAYX UPI PAYOUT
// ============================================

app.post(
  '/api/withdrawals/request',
  authenticate,
  async (req, res) => {
    const uid = req.user.uid;

    let withdrawalId = null;

    try {
      const amount = Number(req.body.amount);

      const upiId = safeText(
        req.body.upiId,
        320
      );

      if (
        !Number.isFinite(amount) ||
        amount < 10 ||
        amount > 100000 ||
        Math.round(amount * 100) !== amount * 100
      ) {
        return apiError(
          res,
          400,
          'Enter a valid withdrawal amount'
        );
      }

      if (!validUpi(upiId)) {
        return apiError(
          res,
          400,
          'Enter a valid UPI ID'
        );
      }

      if (
        safeText(req.body.method || 'UPI', 10).toUpperCase() !== 'UPI'
      ) {
        return apiError(
          res,
          400,
          'Only UPI withdrawal is supported'
        );
      }

      const minSnap = await db
        .ref('settings/minWithdraw')
        .get();

      const minimum = Number(minSnap.val() || 10);

      if (
        !Number.isFinite(minimum) ||
        amount < minimum
      ) {
        return apiError(
          res,
          400,
          `Minimum withdrawal is ₹${minimum}`
        );
      }

      const userRef = db.ref(`users/${uid}`);

      const userSnap = await userRef.get();

      if (!userSnap.exists()) {
        return apiError(
          res,
          404,
          'User wallet not found'
        );
      }

      const profile = userSnap.val() || {};

      // Atomic wallet deduction.
      const walletTx = await userRef.transaction(user => {
        if (!user) return;

        const wc = Number(user.winningCash || 0);
        const bal = Number(user.balance || 0);

        if (
          !Number.isFinite(wc) ||
          !Number.isFinite(bal) ||
          wc < amount ||
          bal < amount
        ) {
          return;
        }

        user.winningCash = money(wc - amount);
        user.balance = money(bal - amount);

        return user;
      });

      if (!walletTx.committed) {
        return apiError(
          res,
          409,
          'Insufficient or changed withdrawable balance. Refresh and try again.'
        );
      }

      const gstAmount = money(
        amount * GST_RATE
      );

      const netAmount = money(
        amount - gstAmount
      );

      const withdrawalRef = db
        .ref('withdrawals')
        .push();

      withdrawalId = withdrawalRef.key;

      const idem = crypto.randomUUID();

      const w = {
        userId: uid,

        userName: safeText(
          profile.displayName ||
          profile.name ||
          'User',
          100
        ),

        userEmail: safeText(
          req.user.email || '',
          150
        ),

        requestedAmount: amount,
        amount: netAmount,

        gstPercent: 2.5,
        gstAmount,
        netAmount,

        method: 'UPI',
        upiId,

        methodDetails: {
          methodName: 'UPI',
          providerName: 'RazorpayX',
          accountInfo: upiId,
          upiId
        },

        walletDeducted: true,
        status: 'payout_creating',
        payoutProvider: 'razorpayx',
        payoutIdempotencyKey: idem,

        requestTimestamp:
          admin.database.ServerValue.TIMESTAMP
      };

      const writes = {};

      writes[`withdrawals/${withdrawalId}`] = w;

      writes[
        `transactions/${uid}/withdraw_${withdrawalId}`
      ] = {
        type: 'withdraw_request',
        amount: -amount,

        description:
          `RazorpayX UPI Withdrawal | GST ₹${gstAmount} | Receive ₹${netAmount}`,

        timestamp:
          admin.database.ServerValue.TIMESTAMP,

        withdrawalId,
        requestedAmount: amount,
        gstAmount,
        netAmount
      };

      try {
        await db.ref().update(writes);

      } catch (e) {
        await db
          .ref(`withdrawalRecovery/${withdrawalId}`)
          .set({
            userId: uid,
            amount,
            status: 'review_required',
            reason: 'Could not save withdrawal record',
            createdAt: Date.now()
          });

        return apiError(
          res,
          500,
          'Withdrawal requires support review. Do not submit again.'
        );
      }

      // ========================================
      // CREATE RAZORPAYX CONTACT
      // ========================================

      const displayName = safeText(
        profile.displayName ||
        profile.name ||
        'Claszon User',
        50
      );

      const contact = await razorpayRequest(
        '/contacts',
        {
          method: 'POST',

          body: {
            name:
              displayName.length >= 3
                ? displayName
                : 'Claszon User',

            email: safeText(
              req.user.email ||
              'support@claszon.app',
              150
            ),

            type: 'customer',

            reference_id:
              `clz_${withdrawalId}`.slice(0, 40),

            notes: {
              withdrawal_id: withdrawalId
            }
          }
        },
        true
      );

      // ========================================
      // CREATE RAZORPAYX UPI FUND ACCOUNT
      // ========================================

      const fundAccount = await razorpayRequest(
        '/fund_accounts',
        {
          method: 'POST',

          body: {
            contact_id: contact.id,

            account_type: 'vpa',

            vpa: {
              address: upiId
            }
          }
        },
        true
      );

      // ========================================
      // CREATE REAL UPI PAYOUT
      // ========================================

      const payoutBody = {
        account_number:
          process.env.RAZORPAYX_ACCOUNT_NUMBER,

        fund_account_id: fundAccount.id,

        amount: Math.round(netAmount * 100),

        currency: 'INR',

        mode: 'UPI',

        purpose: 'payout',

        queue_if_low_balance: true,

        reference_id:
          `clz_${withdrawalId}`.slice(0, 40),

        narration: 'Claszon payout',

        notes: {
          withdrawal_id: withdrawalId,
          user_id: uid.slice(0, 80)
        }
      };

      try {
        const payout = await razorpayRequest(
          '/payouts',
          {
            method: 'POST',
            body: payoutBody,
            payoutIdempotency: idem
          },
          true
        );

        const status = String(
          payout.status || 'pending'
        ).toLowerCase();

        await withdrawalRef.update({
          status:
            status === 'processed'
              ? 'completed'
              : [
                  'reversed',
                  'failed',
                  'cancelled',
                  'rejected'
                ].includes(status)
                ? 'payout_failed'
                : 'pending',

          razorpayPayoutId: payout.id || '',

          payoutStatus: status,

          payoutMode: payout.mode || 'UPI',

          payoutUtr: payout.utr || '',

          payoutCreatedAt:
            payout.created_at || Date.now(),

          payoutResponseAt: Date.now()
        });

        if (
          [
            'reversed',
            'failed',
            'cancelled',
            'rejected'
          ].includes(status)
        ) {
          await refundWithdrawalOnce(
            withdrawalId,
            { ...w, userId: uid },
            `RazorpayX payout ${status}`
          );

          return res.status(502).json({
            success: false,
            message:
              'UPI payout failed. The withdrawn amount has been refunded.'
          });
        }

        return res.json({
          success: true,

          message:
            status === 'processed'
              ? 'UPI payout completed successfully'
              : 'Withdrawal request accepted. RazorpayX is processing your UPI payout.',

          withdrawalId,
          requestedAmount: amount,
          gstAmount,
          netAmount,
          payoutStatus: status,

          status:
            status === 'processed'
              ? 'completed'
              : 'processing'
        });

      } catch (payoutError) {
        console.error(
          '[razorpayx-payout-create]',
          payoutError.message
        );

        if (
          payoutError.httpStatus &&
          payoutError.httpStatus >= 400 &&
          payoutError.httpStatus < 500
        ) {
          await withdrawalRef.update({
            status: 'payout_failed',
            payoutError: safeText(
              payoutError.message,
              200
            ),
            payoutResponseAt: Date.now()
          });

          await refundWithdrawalOnce(
            withdrawalId,
            { ...w, userId: uid },
            'RazorpayX rejected payout request'
          );

          return res.status(502).json({
            success: false,
            message:
              'RazorpayX could not accept the payout. Your withdrawn amount has been refunded.'
          });
        }

        // Timeout or server error can be ambiguous.
        // Do not refund until actual payout status is confirmed.

        await withdrawalRef.update({
          status: 'pending',
          payoutError: safeText(
            payoutError.message,
            200
          ),
          payoutResponseAt: Date.now()
        });

        return res.status(202).json({
          success: true,

          message:
            'Withdrawal submitted and is being checked. Do not submit again; check status shortly.',

          withdrawalId,
          requestedAmount: amount,
          gstAmount,
          netAmount,
          status: 'pending'
        });
      }

    } catch (e) {
      console.error(
        '[withdrawal-request]',
        e.message
      );

      return apiError(
        res,
        500,
        'Unable to submit withdrawal request.'
      );
    }
  }
);

// ============================================
// ADMIN CHECK PAYOUT STATUS
// ============================================

app.post(
  '/api/admin/withdrawals/:withdrawalId/check-payout',
  authenticate,
  requireAdmin,
  async (req, res) => {
    try {
      const id = safeText(
        req.params.withdrawalId,
        150
      );

      const snap = await db
        .ref(`withdrawals/${id}`)
        .get();

      if (!snap.exists()) {
        return apiError(
          res,
          404,
          'Withdrawal not found'
        );
      }

      const w = snap.val();

      if (!w.razorpayPayoutId) {
        return apiError(
          res,
          409,
          'No RazorpayX payout ID is recorded. Check RazorpayX dashboard using the reference ID.'
        );
      }

      const p = await razorpayRequest(
        `/payouts/${encodeURIComponent(w.razorpayPayoutId)}`,
        {},
        true
      );

      const status = String(
        p.status || 'pending'
      ).toLowerCase();

      const mapped =
        status === 'processed'
          ? 'completed'
          : [
              'reversed',
              'failed',
              'cancelled',
              'rejected'
            ].includes(status)
            ? 'payout_failed'
            : 'pending';

      await db
        .ref(`withdrawals/${id}`)
        .update({
          status: mapped,
          payoutStatus: status,
          payoutUtr: p.utr || '',
          payoutCheckedAt: Date.now()
        });

      if (
        mapped === 'payout_failed' &&
        w.status !== 'rejected'
      ) {
        await refundWithdrawalOnce(
          id,
          w,
          `RazorpayX payout ${status}`
        );
      }

      return res.json({
        success: true,
        payoutStatus: status,
        status: mapped,
        utr: p.utr || ''
      });

    } catch (e) {
      console.error(
        '[admin-check-payout]',
        e.message
      );

      return apiError(
        res,
        502,
        'Could not retrieve RazorpayX payout status'
      );
    }
  }
);

// ============================================
// RAZORPAY PAYMENT WEBHOOK
// ============================================

app.post(
  '/api/razorpay/webhook',
  async (req, res) => {
    try {
      const signature = String(
        req.headers['x-razorpay-signature'] || ''
      );

      const expected = crypto
        .createHmac(
          'sha256',
          process.env.RAZORPAY_WEBHOOK_SECRET
        )
        .update(req.rawBody || Buffer.alloc(0))
        .digest('hex');

      if (
        !timingSafeHexEqual(
          expected,
          signature
        )
      ) {
        return res
          .status(400)
          .send('Invalid webhook signature');
      }

      const event = req.body?.event;

      if (event === 'payment.captured') {
        const payment =
          req.body.payload?.payment?.entity;

        if (
          payment?.order_id &&
          payment?.id
        ) {
          const snap = await db
            .ref(`razorpayOrders/${payment.order_id}`)
            .get();

          if (snap.exists()) {
            await creditWallet(
              payment.order_id,
              payment.id,
              snap.val()
            );
          }
        }
      }

      return res.json({ success: true });

    } catch (e) {
      console.error(
        '[razorpay-webhook]',
        e.message
      );

      return res
        .status(500)
        .json({ success: false });
    }
  }
);

// ============================================
// RAZORPAYX PAYOUT WEBHOOK
// ============================================

app.post(
  '/api/razorpayx/webhook',
  async (req, res) => {
    try {
      const signature = String(
        req.headers['x-razorpay-signature'] || ''
      );

      const expected = crypto
        .createHmac(
          'sha256',
          process.env.RAZORPAYX_WEBHOOK_SECRET
        )
        .update(req.rawBody || Buffer.alloc(0))
        .digest('hex');

      if (
        !timingSafeHexEqual(
          expected,
          signature
        )
      ) {
        return res
          .status(400)
          .send('Invalid webhook signature');
      }

      const event = req.body?.event;

      const payout =
        req.body?.payload?.payout?.entity;

      const withdrawalId = safeText(
        payout?.reference_id ||
        payout?.notes?.withdrawal_id,
        150
      ).replace(/^clz_/, '');

      if (payout && withdrawalId) {
        const ref = db.ref(
          `withdrawals/${withdrawalId}`
        );

        const snap = await ref.get();

        if (snap.exists()) {
          const w = snap.val();

          const status = String(
            payout.status || ''
          ).toLowerCase();

          const final =
            status === 'processed'
              ? 'completed'
              : [
                  'reversed',
                  'failed',
                  'cancelled',
                  'rejected'
                ].includes(status)
                ? 'payout_failed'
                : 'pending';

          await ref.update({
            status: final,
            payoutStatus: status,

            razorpayPayoutId:
              payout.id ||
              w.razorpayPayoutId ||
              '',

            payoutUtr: payout.utr || '',

            payoutUpdatedAt: Date.now()
          });

          if (final === 'payout_failed') {
            await refundWithdrawalOnce(
              withdrawalId,
              w,
              `RazorpayX payout ${status || event}`
            );
          }
        }
      }

      return res.json({ success: true });

    } catch (e) {
      console.error(
        '[razorpayx-webhook]',
        e.message
      );

      return res
        .status(500)
        .json({ success: false });
    }
  }
);

// ============================================
// UNKNOWN API ROUTE
// ============================================

app.use((req, res) => {
  return apiError(
    res,
    404,
    'API route not found'
  );
});

// ============================================
// GLOBAL ERROR HANDLER
// ============================================

app.use((err, req, res, next) => {
  console.error(
    '[server-error]',
    err.message
  );

  if (res.headersSent) {
    return next(err);
  }

  return apiError(
    res,
    500,
    'Internal server error'
  );
});

// ============================================
// START SERVER
// ============================================

const PORT = Number(
  process.env.PORT || 3000
);

app.listen(PORT, '0.0.0.0', () => {
  console.log(
    `CLASZON RAZORPAY BACKEND RUNNING on ${PORT}; GST ${GST_RATE * 100}%`
  );
});
