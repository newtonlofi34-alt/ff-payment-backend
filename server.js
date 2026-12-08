require('dotenv').config();

const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');
const crypto = require('crypto');

const requiredEnv = [
  'ZAPUPI_ZAP_KEY',
  'FIREBASE_DATABASE_URL',
  'FIREBASE_SERVICE_ACCOUNT_JSON',
  'PUBLIC_BASE_URL'
];

for (const name of requiredEnv) {
  if (!process.env[name]) {
    throw new Error(`Missing environment variable: ${name}`);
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
app.set("trust proxy", 1);

// Only trust the proxy when explicitly configured by the hosting platform.
if (process.env.TRUST_PROXY === 'true') app.set('trust proxy', 1);

const allowedOrigins = (process.env.FRONTEND_ORIGINS || '')
  .split(',')
  .map(x => x.trim())
  .filter(Boolean);

app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Idempotency-Key'],
  credentials: false,
  maxAge: 600
}));

app.use(express.json({ limit: '50kb', strict: true }));
app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 50 }));

app.use('/api/', rateLimit({
  windowMs: 60000,
  limit: 60
}));

const CREATE_URL = 'https://pay.zapupi.com/api/create-order';
const STATUS_URL = 'https://pay.zapupi.com/api/order-status';

const BASE_URL = process.env.PUBLIC_BASE_URL.replace(/\/$/, '');
const RETURN_URL = process.env.APP_RETURN_URL || '';

const GST_RATE = 0.025; // 2.5% GST

function roundMoney(value) {
  return Number(Number(value).toFixed(2));
}

function errorResponse(res, code, message) {
  return res.status(code).json({
    status: 'error',
    success: false,
    message
  });
}

async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const match = header.match(/^Bearer (.+)$/i);

    if (!match) {
      return errorResponse(res, 401, 'Login required');
    }

    req.user = await admin.auth().verifyIdToken(match[1]);
    next();
  } catch (error) {
    return errorResponse(res, 401, 'Invalid login token');
  }
}

async function zapupiRequest(url, body) {
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000)
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.message || 'ZapUPI request failed');
  }

  return data;
}

function normalizeStatus(value) {
  const status = String(value || '').trim().toLowerCase();

  if (['success', 'successful', 'paid', 'completed'].includes(status)) {
    return 'success';
  }

  if (['failed', 'failure', 'cancelled', 'canceled', 'expired'].includes(status)) {
    return 'failed';
  }

  return 'pending';
}

async function verifyPayment(orderId) {
  const result = await zapupiRequest(STATUS_URL, {
    zap_key: process.env.ZAPUPI_ZAP_KEY,
    order_id: orderId
  });

  if (result.status !== 'success' || !result.data) {
    throw new Error(result.message || 'Payment verification failed');
  }

  return result.data;
}

async function creditWallet(orderId, order, payment) {
  const expectedAmount = Number(order.amount);

  const paidAmount =
    payment.amount !== undefined &&
    payment.amount !== null &&
    payment.amount !== ''
      ? Number(payment.amount)
      : expectedAmount;

  if (
    !Number.isFinite(expectedAmount) ||
    expectedAmount <= 0 ||
    !Number.isFinite(paidAmount) ||
    Math.abs(paidAmount - expectedAmount) > 0.009
  ) {
    throw new Error('Payment amount mismatch or invalid order amount');
  }

  if (!order.uid || typeof order.uid !== 'string') {
    throw new Error('Invalid order owner');
  }

  const gstAmount = order.gstAmount !== undefined
    ? roundMoney(order.gstAmount)
    : roundMoney(paidAmount * GST_RATE);

  const netCreditAmount = order.creditAmount !== undefined
    ? roundMoney(order.creditAmount)
    : roundMoney(paidAmount - gstAmount);

  if (
    !Number.isFinite(gstAmount) ||
    gstAmount < 0 ||
    !Number.isFinite(netCreditAmount) ||
    netCreditAmount <= 0 ||
    Math.abs(roundMoney(netCreditAmount + gstAmount) - roundMoney(paidAmount)) > 0.01
  ) {
    throw new Error('Invalid recharge calculation');
  }

  const userRef = db.ref(`users/${order.uid}`);

  const markerKey = crypto
    .createHash('sha256')
    .update(String(orderId))
    .digest('hex');

  let alreadyCredited = false;

  // Balance increment and per-order idempotency marker are committed in ONE
  // transaction on the user's record. A retry cannot credit the same order twice.
  const userTx = await userRef.transaction(user => {
    if (!user) return;

    const processed = user.processedZapupiOrders || {};

    if (processed[markerKey]) return user;

    const currentBalance = Number(user.balance || 0);

    if (!Number.isFinite(currentBalance) || currentBalance < 0) return;

    user.balance = roundMoney(currentBalance + netCreditAmount);

    user.processedZapupiOrders = {
      ...processed,
      [markerKey]: {
        orderId: String(orderId),
        amount: netCreditAmount,
        processedAt: Date.now()
      }
    };

    return user;
  });

  if (!userTx.committed || !userTx.snapshot.exists()) {
    const latest = await userRef.get();
    const markers = latest.val()?.processedZapupiOrders || {};

    alreadyCredited = Boolean(markers[markerKey]);

    if (!alreadyCredited) {
      throw new Error('Wallet credit transaction failed');
    }
  } else {
    const markers = userTx.snapshot.val()?.processedZapupiOrders || {};
    alreadyCredited = Boolean(markers[markerKey]);
  }

  // Stable transaction key makes transaction-history writes idempotent too.
  await db.ref(`transactions/${order.uid}/zapupi_${markerKey}`).set({
    type: 'deposit',
    amount: netCreditAmount,
    grossAmount: roundMoney(paidAmount),
    gstAmount,
    description: `ZapUPI Wallet Recharge (2.5% GST: ₹${gstAmount})`,
    timestamp: admin.database.ServerValue.TIMESTAMP,
    details: {
      orderId: String(orderId),
      txnId: String(payment.txn_id || '').slice(0, 100),
      utr: String(payment.utr || '').slice(0, 100)
    }
  });

  await db.ref(`zapupiOrders/${orderId}`).update({
    status: 'success',
    credited: true,
    verifiedAmount: roundMoney(paidAmount),
    gstAmount,
    creditedAmount: netCreditAmount,
    txnId: String(payment.txn_id || '').slice(0, 100),
    utr: String(payment.utr || '').slice(0, 100),
    verifiedAt: admin.database.ServerValue.TIMESTAMP
  });

  return { credited: true, alreadyCredited };
}

async function processOrder(orderId) {
  if (!/^ZP[0-9]{13}[A-F0-9]{10}$/i.test(String(orderId))) {
    throw new Error('Invalid order ID');
  }

  const orderSnap = await db.ref(`zapupiOrders/${orderId}`).get();

  if (!orderSnap.exists()) {
    throw new Error('Order not found');
  }

  const order = orderSnap.val();

  if (order.status === 'success' && order.credited === true) {
    return {
      payment_status: 'success',
      order_id: orderId,
      credited: true
    };
  }

  const payment = await verifyPayment(orderId);
  const status = normalizeStatus(payment.status);

  if (status === 'success') {
    await creditWallet(orderId, order, payment);

    return {
      payment_status: 'success',
      order_id: orderId,
      credited: true
    };
  }

  await db.ref(`zapupiOrders/${orderId}`).update({
    status,
    lastCheckedAt: admin.database.ServerValue.TIMESTAMP
  });

  return {
    payment_status: status,
    order_id: orderId,
    credited: false
  };
}
// ============================================
// HEALTH CHECK
// ============================================

app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'Claszon Payment Backend',
    timestamp: new Date().toISOString()
  });
});


// ============================================
// CREATE ZAPUPI PAYMENT ORDER
// ============================================

app.post('/api/payments/create-order', authenticate, async (req, res) => {
  try {
    const uid = req.user.uid;
    const amount = Number(req.body.amount);

    if (
      !Number.isFinite(amount) ||
      amount < 10 ||
      amount > 1000 ||
      Math.round(amount * 100) !== amount * 100
    ) {
      return errorResponse(res, 400, 'Enter a valid amount between ₹10 and ₹1000');
    }

    const userSnap = await db.ref(`users/${uid}`).get();

    if (!userSnap.exists()) {
      return errorResponse(res, 404, 'User profile not found');
    }

    const user = userSnap.val() || {};

    const orderId =
      'ZP' +
      Date.now().toString() +
      crypto.randomBytes(5).toString('hex').toUpperCase();

    const gstAmount = roundMoney(amount * GST_RATE);
    const creditAmount = roundMoney(amount - gstAmount);

    const orderRef = db.ref(`zapupiOrders/${orderId}`);

    await orderRef.set({
      orderId,
      uid,
      amount,
      gstAmount,
      creditAmount,
      status: 'creating',
      credited: false,
      createdAt: admin.database.ServerValue.TIMESTAMP
    });

    const gatewayPayload = {
      zap_key: process.env.ZAPUPI_ZAP_KEY,
      amount: amount.toFixed(2),
      order_id: orderId,
      remark: `Claszon Wallet Recharge ${orderId}`,
      redirect_url: RETURN_URL || BASE_URL
    };

    const gateway = await zapupiRequest(CREATE_URL, gatewayPayload);

    const paymentUrl = String(
      gateway.payment_url ||
      gateway.payment_link ||
      gateway.url ||
      gateway.data?.payment_url ||
      gateway.data?.payment_link ||
      gateway.data?.url ||
      ''
    ).trim();

    let safePaymentUrl = '';

    try {
      const parsedUrl = new URL(paymentUrl);

      if (
        parsedUrl.protocol === 'https:' &&
        (
          parsedUrl.hostname === 'pay.zapupi.com' ||
          parsedUrl.hostname.endsWith('.zapupi.com')
        )
      ) {
        safePaymentUrl = parsedUrl.toString();
      }
    } catch (_) {}

    if (gateway.status !== 'success' || !safePaymentUrl) {
      await orderRef.update({
        status: 'failed',
        failureReason: 'Payment link not received'
      });

      return errorResponse(
        res,
        502,
        gateway.message || 'ZapUPI payment link was not received'
      );
    }

    await orderRef.update({
      status: 'pending',
      paymentUrl: safePaymentUrl,
      txnId: String(
        gateway.txn_id || gateway.data?.txn_id || ''
      ).slice(0, 100)
    });

    console.log('[payment-order-created]', {
      orderId,
      uidPrefix: uid.slice(0, 8),
      amount
    });

    return res.json({
      status: 'success',
      success: true,
      order_id: orderId,
      payment_url: safePaymentUrl,
      paymentUrl: safePaymentUrl,
      gst_amount: gstAmount,
      credit_amount: creditAmount
    });

  } catch (error) {
    console.error('Create payment order error:', error.message);

    return errorResponse(
      res,
      502,
      'Unable to create payment order. Please try again.'
    );
  }
});
// ============================================
// PAYMENT STATUS API
// ============================================

app.get('/api/payments/:orderId/status', authenticate, async (req, res) => {
  try {
    const orderId = String(req.params.orderId || '').trim();

    if (!/^ZP[0-9]{13}[A-F0-9]{10}$/i.test(orderId)) {
      return errorResponse(res, 400, 'Invalid order ID');
    }

    const orderSnap = await db.ref(`zapupiOrders/${orderId}`).get();

    if (!orderSnap.exists()) {
      return errorResponse(res, 404, 'Order not found');
    }

    const order = orderSnap.val();

    if (order.uid !== req.user.uid) {
      return errorResponse(res, 403, 'Access denied');
    }

    const result = await processOrder(orderId);

    return res.json({
      success: true,
      ...result
    });

  } catch (error) {
    console.error('Payment status error:', error.message);

    return errorResponse(
      res,
      502,
      'Payment verification unavailable. Please try again.'
    );
  }
});


// ============================================
// UPI WITHDRAWAL REQUEST API
// ============================================

// ============================================
// CLASZON - SECURE UPI WITHDRAWAL REQUEST
// Withdrawable wallet: winningCash
// GST: 2.5%
// ============================================

app.post('/api/withdrawals/request', authenticate, async (req, res) => {
    const uid = req.user.uid;

    try {
        const amount = Number(req.body.amount);
        const upiId = String(req.body.upiId || '').trim();
        const method = String(req.body.method || 'UPI').trim();

        // Amount validation
        if (
            !Number.isFinite(amount) ||
            amount < 10 ||
            amount > 100000 ||
            Math.round(amount * 100) !== amount * 100
        ) {
            return errorResponse(res, 400, 'Enter a valid withdrawal amount');
        }

        // UPI validation
        if (!/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)) {
            return errorResponse(res, 400, 'Enter a valid UPI ID');
        }

        if (method !== 'UPI') {
            return errorResponse(res, 400, 'Only UPI withdrawal is supported');
        }

        // Minimum withdrawal setting
        const settingsSnap = await db.ref('settings/minWithdraw').get();
        const minWithdraw = Number(settingsSnap.val() || 10);

        if (amount < minWithdraw) {
            return errorResponse(res, 400, `Minimum withdrawal is ₹${minWithdraw}`);
        }

        const userRef = db.ref(`users/${uid}`);

        // Confirm exact user record
        const beforeSnap = await userRef.get();

        if (!beforeSnap.exists()) {
            return errorResponse(res, 404, 'User wallet not found');
        }

        const before = beforeSnap.val();

        console.log('[WITHDRAWAL CHECK]', {
            uidPrefix: uid.substring(0, 8),
            winningCash: before.winningCash,
            balance: before.balance,
            requestedAmount: amount
        });

        // winningCash is the withdrawable wallet.
        // balance is the overall wallet total.
        const availableWinningCash = Number(before.winningCash || 0);
        const totalBalance = Number(before.balance || 0);

        if (
            !Number.isFinite(availableWinningCash) ||
            !Number.isFinite(totalBalance) ||
            availableWinningCash < amount ||
            totalBalance < amount
        ) {
            return errorResponse(res, 400, 'Insufficient withdrawable balance');
        }

        // Atomic wallet deduction
        const walletTx = await userRef.transaction(user => {
            if (!user || typeof user !== 'object') return;

            const winningCash = Number(user.winningCash || 0);
            const balance = Number(user.balance || 0);

            if (
                !Number.isFinite(winningCash) ||
                !Number.isFinite(balance) ||
                winningCash < amount ||
                balance < amount
            ) {
                return;
            }

            user.winningCash = roundMoney(winningCash - amount);
            user.balance = roundMoney(balance - amount);

            return user;
        });

        if (!walletTx.committed) {
            const latest = walletTx.snapshot.val() || {};

            console.error('[WITHDRAWAL TRANSACTION FAILED]', {
                uidPrefix: uid.substring(0, 8),
                winningCash: latest.winningCash,
                balance: latest.balance,
                requestedAmount: amount
            });

            return errorResponse(
                res,
                409,
                'Wallet changed during withdrawal. Refresh and try again.'
            );
        }

        // GST calculation
        const gstPercent = 2.5;
        const gstAmount = roundMoney(amount * gstPercent / 100);
        const netAmount = roundMoney(amount - gstAmount);

        const withdrawalRef = db.ref('withdrawals').push();
        const transactionRef = db.ref(`transactions/${uid}`).push();

        const profile = walletTx.snapshot.val() || {};

        const updates = {};

        updates[`withdrawals/${withdrawalRef.key}`] = {
            userId: uid,
            userName: String(profile.displayName || 'User').slice(0, 100),
            userEmail: String(req.user.email || '').slice(0, 150),

            amount: netAmount,
            requestedAmount: amount,
            gstPercent: gstPercent,
            gstAmount: gstAmount,
            netAmount: netAmount,

            method: 'UPI',
            upiId: upiId,

            methodDetails: {
                methodName: 'UPI',
                providerName: 'UPI',
                accountInfo: upiId,
                upiId: upiId
            },

            walletDeducted: true,
            status: 'pending',
            requestTimestamp: admin.database.ServerValue.TIMESTAMP
        };

        updates[`transactions/${uid}/${transactionRef.key}`] = {
            type: 'withdraw_request',
            amount: -amount,
            description: `UPI Withdrawal | GST ₹${gstAmount} | Receive ₹${netAmount}`,
            timestamp: admin.database.ServerValue.TIMESTAMP,
            withdrawalId: withdrawalRef.key,
            requestedAmount: amount,
            gstAmount: gstAmount,
            netAmount: netAmount
        };

        try {
            await db.ref().update(updates);
        } catch (writeError) {
            console.error('[WITHDRAWAL SAVE ERROR]', writeError.message);

            // Do not silently issue an automatic second deduction.
            // Mark for manual reconciliation if the database write fails.
            await db.ref(`withdrawalRecovery/${withdrawalRef.key}`).set({
                userId: uid,
                amount: amount,
                status: 'review_required',
                createdAt: Date.now()
            });

            return errorResponse(
                res,
                500,
                'Withdrawal needs support review. Do not submit again.'
            );
        }

        console.log('[WITHDRAWAL SUCCESS]', {
            withdrawalId: withdrawalRef.key,
            amount: amount,
            gst: gstAmount,
            receive: netAmount
        });

        return res.json({
            success: true,
            message: 'Withdrawal request submitted successfully',
            withdrawalId: withdrawalRef.key,
            requestedAmount: amount,
            gstAmount: gstAmount,
            netAmount: netAmount,
            status: 'pending'
        });

    } catch (error) {
        console.error('[WITHDRAWAL ERROR]', error.message);

        return errorResponse(
            res,
            500,
            'Unable to submit withdrawal request'
        );
    }
});
// ==========================================
// PART 4/5
// ADMIN WITHDRAWAL APPROVAL / REJECTION
// ZAPUPI WEBHOOK
// ==========================================

// Get authenticated user's UID
function getRequestUid(req) {
  return req.uid || req.user?.uid || req.decodedToken?.uid || null;
}

// Verify that the logged-in user is the admin
async function requireAdmin(req, res, next) {
  try {
    const uid = getRequestUid(req);

    if (!uid) {
      return res.status(401).json({
        success: false,
        message: "Authentication required"
      });
    }

    const adminSnap = await db.ref("adminConfig/adminUid").get();

    if (!adminSnap.exists() || adminSnap.val() !== uid) {
      return res.status(403).json({
        success: false,
        message: "Admin access denied"
      });
    }

    req.adminUid = uid;
    next();

  } catch (error) {
    console.error("Admin verification error:", error);

    return res.status(500).json({
      success: false,
      message: "Admin verification failed"
    });
  }
}


// ------------------------------------------
// ADMIN: APPROVE WITHDRAWAL
// Admin must manually transfer UPI payment first
// ------------------------------------------

app.post(
  "/api/admin/withdrawals/:withdrawalId/approve",
  authenticate,
  requireAdmin,
  async (req, res) => {
    try {
      const withdrawalId = String(req.params.withdrawalId || "").trim();

      if (!/^[A-Za-z0-9_-]{5,150}$/.test(withdrawalId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid withdrawal ID"
        });
      }

      const withdrawalRef = db.ref(`withdrawals/${withdrawalId}`);
      const withdrawalSnap = await withdrawalRef.get();

      if (!withdrawalSnap.exists()) {
        return res.status(404).json({
          success: false,
          message: "Withdrawal request not found"
        });
      }

      const withdrawal = withdrawalSnap.val();

      if (withdrawal.status !== "pending") {
        return res.status(409).json({
          success: false,
          message: "This withdrawal is already processed"
        });
      }

      // Admin must confirm that manual UPI transfer is completed.
      if (req.body?.paymentConfirmed !== true) {
        return res.status(400).json({
          success: false,
          message: "Confirm manual UPI payment before approval"
        });
      }

      const paymentReference = String(
        req.body?.paymentReference || ""
      ).trim().slice(0, 120);

      if (!paymentReference) {
        return res.status(400).json({
          success: false,
          message: "Payment reference is required"
        });
      }

      // Change status only if request is still pending.
      const result = await withdrawalRef.transaction(current => {
        if (!current || current.status !== "pending") {
          return;
        }

        current.status = "completed";
        current.paymentReference = paymentReference;
        current.processedBy = req.adminUid;
        current.processedAt = Date.now();

        return current;
      });

      if (!result.committed) {
        return res.status(409).json({
          success: false,
          message: "Withdrawal was already processed"
        });
      }

      return res.json({
        success: true,
        message: "Withdrawal approved successfully",
        withdrawalId
      });

    } catch (error) {
      console.error("Withdrawal approval error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to approve withdrawal"
      });
    }
  }
);


// ------------------------------------------
// ADMIN: REJECT WITHDRAWAL + REFUND USER
// Refund is protected against duplicate processing
// ------------------------------------------

app.post(
  "/api/admin/withdrawals/:withdrawalId/reject",
  authenticate,
  requireAdmin,
  async (req, res) => {
    try {
      const withdrawalId = String(req.params.withdrawalId || "").trim();

      if (!/^[A-Za-z0-9_-]{5,150}$/.test(withdrawalId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid withdrawal ID"
        });
      }

      const withdrawalRef = db.ref(`withdrawals/${withdrawalId}`);
      const withdrawalSnap = await withdrawalRef.get();

      if (!withdrawalSnap.exists()) {
        return res.status(404).json({
          success: false,
          message: "Withdrawal request not found"
        });
      }

      const withdrawal = withdrawalSnap.val();

      if (withdrawal.status !== "pending") {
        return res.status(409).json({
          success: false,
          message: "This withdrawal is already processed"
        });
      }

      const uid = withdrawal.userId;

      if (!uid) {
        return res.status(400).json({
          success: false,
          message: "Withdrawal user information is missing"
        });
      }

      // Refund the original requested amount, including GST,
      // because a rejected withdrawal should not charge GST.
      const refundAmount = roundMoney(
        Number(withdrawal.requestedAmount || withdrawal.amount || 0)
      );

      if (!Number.isFinite(refundAmount) || refundAmount <= 0) {
        return res.status(400).json({
          success: false,
          message: "Invalid refund amount"
        });
      }

      // Claim the refund before crediting the wallet.
      const refundRef = db.ref(
        `withdrawalRefunds/${withdrawalId}`
      );

      const claim = await refundRef.transaction(current => {
        if (current) return;

        return {
          status: "processing",
          userId: uid,
          amount: refundAmount,
          createdAt: Date.now()
        };
      });

      if (!claim.committed) {
        return res.status(409).json({
          success: false,
          message: "Refund has already been processed or started"
        });
      }

      // Refund wallet once.
      const userRef = db.ref(`users/${uid}`);

      const walletResult = await userRef.transaction(user => {
        if (!user) return;

        const winningCash = Number(user.winningCash || 0);
        const balance = Number(user.balance || 0);

        user.winningCash = roundMoney(winningCash + refundAmount);
        user.balance = roundMoney(balance + refundAmount);

        return user;
      });

      if (!walletResult.committed) {
        await refundRef.update({
          status: "failed",
          failedAt: Date.now()
        });

        return res.status(500).json({
          success: false,
          message: "Wallet refund could not be completed"
        });
      }

      // Mark withdrawal as rejected.
      const rejectResult = await withdrawalRef.transaction(current => {
        if (!current || current.status !== "pending") {
          return;
        }

        current.status = "rejected";
        current.rejectionReason = String(
          req.body?.reason || "Rejected by admin"
        ).slice(0, 200);
        current.refundedAmount = refundAmount;
        current.processedBy = req.adminUid;
        current.processedAt = Date.now();

        return current;
      });

      if (!rejectResult.committed) {
        // Do not automatically refund again.
        // The refund marker prevents duplicate credits.
        await refundRef.update({
          status: "credited_with_status_error",
          creditedAt: Date.now()
        });

        return res.status(409).json({
          success: false,
          message: "Refund credited, but withdrawal status needs admin review"
        });
      }

      await refundRef.update({
        status: "completed",
        creditedAt: Date.now()
      });

      return res.json({
        success: true,
        message: "Withdrawal rejected and amount refunded",
        withdrawalId,
        refundedAmount: refundAmount
      });

    } catch (error) {
      console.error("Withdrawal rejection error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to reject withdrawal"
      });
    }
  }
);


// ------------------------------------------
// ZAPUPI WEBHOOK
// Payment status is verified using ZapUPI API
// before wallet credit.
// ------------------------------------------

app.post("/api/zapupi/webhook", async (req, res) => {
  try {
    const orderId = String(
      req.body?.order_id ||
      req.body?.orderId ||
      ""
    ).trim();

    if (!orderId) {
      return res.status(400).json({
        success: false,
        message: "Order ID missing"
      });
    }

    const orderSnap = await db.ref(
      `zapupiOrders/${orderId}`
    ).get();

    if (!orderSnap.exists()) {
      return res.status(404).json({
        success: false,
        message: "Order not found"
      });
    }

    const order = orderSnap.val();

    // Verify payment directly with ZapUPI.
    const processed = await processOrder(orderId, order);

    return res.json({
      success: true,
      processed
    });

  } catch (error) {
    console.error("ZapUPI webhook error:", error);

    return res.status(500).json({
      success: false,
      message: "Webhook processing failed"
    });
  }
});

// ==========================================
// PART 5/5
// FINAL ERROR HANDLING + SERVER START
// ==========================================

// Unknown API route
app.use((req, res) => {
  return res.status(404).json({
    success: false,
    message: "API route not found"
  });
});


// Global error handler
app.use((error, req, res, next) => {
  console.error("Server error:", error);

  if (res.headersSent) {
    return next(error);
  }

  return res.status(500).json({
    success: false,
    message: "Internal server error"
  });
});


// Start server
const PORT = Number(process.env.PORT || 3000);

app.listen(PORT, "0.0.0.0", () => {
  console.log("----------------------------------");
  console.log("CLASZON PAYMENT BACKEND RUNNING");
  console.log("Port:", PORT);
  console.log("Environment:", process.env.NODE_ENV || "production");
  console.log("GST Rate:", GST_RATE * 100 + "%");
  console.log("----------------------------------");
});
