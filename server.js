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

app.use(express.urlencoded({
  extended: false,
  limit: '20kb',
  parameterLimit: 50
}));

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

  const userTx = await userRef.transaction(user => {
    if (!user) return;

    const processed = user.processedZapupiOrders || {};

    if (processed[markerKey]) return user;

    const currentBalance = Number(user.balance || 0);

    if (!Number.isFinite(currentBalance) || currentBalance < 0) {
      return;
    }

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

  return {
    credited: true,
    alreadyCredited
  };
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
// ==========================================
// TOURNAMENT JOIN API
// ==========================================

app.post(
  '/api/tournaments/:tournamentId/join',
  authenticate,
  async (req, res) => {

    const uid = req.user.uid;

    const tournamentId = String(
      req.params.tournamentId || ''
    ).trim();

    const username = String(
      req.body.username ||
      req.user.name ||
      req.user.email ||
      'Player'
    ).trim().slice(0, 60);

    const gameUid = String(
      req.body.gameUid || ''
    ).trim().slice(0, 30);

    const teammates = Array.isArray(req.body.teammates)
      ? req.body.teammates
      : [];

    const selectedSlots = Array.isArray(req.body.selectedSlots)
      ? [...new Set(
          req.body.selectedSlots
            .map(x => String(x).trim())
            .filter(Boolean)
        )]
      : [];

    if (!/^[A-Za-z0-9_-]{1,100}$/.test(tournamentId)) {
      return errorResponse(
        res,
        400,
        'Invalid tournament ID'
      );
    }

    if (
      !username ||
      !gameUid ||
      !/^[0-9]{5,20}$/.test(gameUid)
    ) {
      return errorResponse(
        res,
        400,
        'Enter a valid player name and Free Fire UID'
      );
    }

    if (
      teammates.length > 3 ||
      teammates.some(p => !p || typeof p !== 'object')
    ) {
      return errorResponse(
        res,
        400,
        'Invalid teammate details'
      );
    }

    const teamSize = teammates.length + 1;

    const cleanTeammates = teammates.map(p => ({
      username: String(
        p.username || p.name || ''
      ).trim().slice(0, 60),

      gameUid: String(
        p.gameUid || p.uid || ''
      ).trim().slice(0, 30)
    }));

    if (
      cleanTeammates.some(p =>
        !p.username ||
        !/^[0-9]{5,20}$/.test(p.gameUid)
      )
    ) {
      return errorResponse(
        res,
        400,
        'Enter valid teammate names and Free Fire UIDs'
      );
    }

    // Firebase database references
    const tournamentRef = db.ref(
      `tournaments/${tournamentId}`
    );

    const userRef = db.ref(
      `users/${uid}`
    );

    let chargedAmount = 0;
    let walletDebited = false;
    let registrationCommitted = false;
    let tournamentData = null;

    try {

      // Read tournament information
      const tournamentSnap = await tournamentRef.get();

      if (!tournamentSnap.exists()) {
        return errorResponse(
          res,
          404,
          'Tournament not found'
        );
      }

      tournamentData = tournamentSnap.val() || {};

      if (
        String(tournamentData.status || '').toLowerCase() !== 'upcoming'
      ) {
        return errorResponse(
          res,
          400,
          'This tournament is not open for joining'
        );
      }

      // Validate entry fee
      const entryFee = Number(
        tournamentData.entryFee || 0
      );

      if (
        !Number.isFinite(entryFee) ||
        entryFee < 0
      ) {
        return errorResponse(
          res,
          400,
          'Tournament entry fee is invalid'
        );
      }

      // Entry fee is charged per team member.
      chargedAmount = roundMoney(
        entryFee * teamSize
      );

      if (
        selectedSlots.length &&
        selectedSlots.length !== Number(
          tournamentData.slotsPerEntry || selectedSlots.length
        )
      ) {
        return errorResponse(
          res,
          400,
          'Select the required number of slots'
        );
      }

      // ======================================
      // WALLET BALANCE CHECK + DEDUCTION
      // ======================================

      const debitTx = await userRef.transaction(profile => {

        if (
          !profile ||
          typeof profile !== 'object' ||
          Array.isArray(profile)
        ) {
          return;
        }

        profile.joinedTournaments =
          profile.joinedTournaments || {};

        profile.tournamentJoinDebits =
          profile.tournamentJoinDebits || {};

        // Prevent duplicate tournament joining
        if (
          profile.joinedTournaments[tournamentId] ||
          profile.tournamentJoinDebits[tournamentId]
        ) {
          return;
        }

        const balance = Number(
          profile.balance || 0
        );

        // Insufficient balance check
        if (
          !Number.isFinite(balance) ||
          balance < chargedAmount
        ) {
          return;
        }

        // Deduct entry fee
        profile.balance = roundMoney(
          balance - chargedAmount
        );

        profile.joinedTournaments[tournamentId] = true;

        profile.tournamentJoinDebits[tournamentId] = {
          amount: chargedAmount,
          status: 'debited',
          createdAt: Date.now()
        };

        return profile;
      });

      if (!debitTx.committed) {

        const latest = debitTx.snapshot?.val() || {};

        if (
          latest.joinedTournaments?.[tournamentId] ||
          latest.tournamentJoinDebits?.[tournamentId]
        ) {
          return errorResponse(
            res,
            409,
            'You have already joined this tournament'
          );
        }

        // Diagnostic log for wallet balance problem
        console.error('[tournament-join-check]', {
          uidPrefix: String(uid).slice(0, 8),
          profileExists: !!latest,
          balance: latest.balance,
          requiredAmount: chargedAmount,
          tournamentId,
          databaseProject: serviceAccount.project_id || 'unknown'
        });

        return res.status(400).json({
          success: false,
          status: 'error',
          message: 'Insufficient wallet balance',
          requiredAmount: chargedAmount,
          availableBalance: Number(latest.balance || 0)
        });
      }

      walletDebited = true;

      // ======================================
      // REGISTER PLAYER IN TOURNAMENT
      // ======================================

      const registrationTx = await tournamentRef.transaction(current => {

        if (
          !current ||
          String(current.status || '').toLowerCase() !== 'upcoming'
        ) {
          return;
        }

        current.registeredPlayers =
          current.registeredPlayers || {};

        current.slots =
          current.slots || {};

        if (current.registeredPlayers[uid]) {
          return;
        }

        const maxPlayers = Number(
          current.maxPlayers || 0
        );

        const registeredCount = Object.keys(
          current.registeredPlayers
        ).length;

        if (
          maxPlayers > 0 &&
          registeredCount >= maxPlayers
        ) {
          return;
        }

        // Check slot availability
        if (selectedSlots.length) {

          for (const slot of selectedSlots) {

            const existing = current.slots[slot];

            if (
              existing &&
              existing !== uid
            ) {
              return;
            }
          }

          // Reserve selected slots
          for (const slot of selectedSlots) {
            current.slots[slot] = uid;
          }
        }

        // Save registered player
        current.registeredPlayers[uid] = {
          uid,
          username,
          gameUid,
          teammates: cleanTeammates,
          selectedSlots,
          teamSize,
          entryFee: chargedAmount,
          joinedAt: Date.now(),
          status: 'registered'
        };

        return current;
      });

      if (!registrationTx.committed) {
        throw new Error(
          'Tournament is full, slots are unavailable, or registration already exists'
        );
      }

      registrationCommitted = true;

      // ======================================
      // UPDATE WALLET DEBIT STATUS
      // ======================================

      try {

        await userRef.child(
          `tournamentJoinDebits/${tournamentId}/status`
        ).set('completed');

        await db.ref(
          `transactions/${uid}/join_${tournamentId}`
        ).set({

          type: 'tournament_entry',

          amount: -chargedAmount,

          description:
            `Tournament entry fee - ${
              String(
                tournamentData.title ||
                tournamentData.name ||
                tournamentId
              ).slice(0, 100)
            }`,

          tournamentId,

          timestamp:
            admin.database.ServerValue.TIMESTAMP
        });

      } catch (ledgerError) {

        console.error(
          'Tournament join ledger write error:',
          ledgerError.message
        );
      }

      // Get updated wallet balance
      const finalUser = (
        await userRef.get()
      ).val() || {};

      return res.json({

        success: true,

        status: 'success',

        message: 'Tournament joined successfully',

        tournamentId,

        balance: Number(
          finalUser.balance || 0
        ),

        entryFee: chargedAmount

      });

    } catch (error) {

      console.error(
        'Tournament join error:',
        error.message
      );

      // ======================================
      // AUTOMATIC REFUND IF JOIN FAILS
      // ======================================

      if (
        walletDebited &&
        !registrationCommitted
      ) {

        try {

          await userRef.transaction(profile => {

            if (
              !profile ||
              typeof profile !== 'object'
            ) {
              return;
            }

            profile.joinedTournaments =
              profile.joinedTournaments || {};

            profile.tournamentJoinDebits =
              profile.tournamentJoinDebits || {};

            const debit =
              profile.tournamentJoinDebits[tournamentId];

            if (
              !debit ||
              debit.status === 'refunded'
            ) {
              return profile;
            }

            profile.balance = roundMoney(
              Number(profile.balance || 0) +
              Number(debit.amount || chargedAmount)
            );

            debit.status = 'refunded';
            debit.refundedAt = Date.now();

            delete profile.joinedTournaments[tournamentId];

            return profile;
          });

        } catch (refundError) {

          console.error(
            'Tournament join refund error:',
            refundError.message
          );
        }
      }

      return errorResponse(
        res,
        400,
        error.message || 'Unable to join tournament'
      );
    }
  }
);
// ==========================================
// HEALTH CHECK
// ==========================================

app.get('/health', (req, res) => {
  res.json({
    status: 'ok'
  });
});


// ==========================================
// CREATE ZAPUPI PAYMENT ORDER
// ==========================================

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
        return errorResponse(
          res,
          400,
          'Amount must be between 10 and 1000'
        );
      }

      // GST 2.5% deducted from entered amount.
      const gstAmount = roundMoney(
        amount * GST_RATE
      );

      const creditAmount = roundMoney(
        amount - gstAmount
      );

      const orderId = 'ZP' +
        Date.now() +
        crypto.randomBytes(5).toString('hex').toUpperCase();

      const orderData = {
        uid: req.user.uid,
        amount,
        gstAmount,
        creditAmount,
        status: 'pending',
        credited: false,
        createdAt: admin.database.ServerValue.TIMESTAMP
      };

      await db.ref(
        `zapupiOrders/${orderId}`
      ).set(orderData);

      const gatewayResponse = await zapupiRequest(
        CREATE_URL,
        {
          zap_key: process.env.ZAPUPI_ZAP_KEY,
          amount,
          order_id: orderId,
          remark: `Claszon wallet recharge ${orderId}`,
          callback_url: `${BASE_URL}/api/zapupi/webhook`,
          redirect_url: RETURN_URL
        }
      );

      const paymentUrl =
        gatewayResponse.payment_url ||
        gatewayResponse.pay_url ||
        gatewayResponse.data?.payment_url ||
        gatewayResponse.data?.pay_url;

      if (!paymentUrl) {
        throw new Error(
          gatewayResponse.message ||
          'Payment URL not received'
        );
      }

      await db.ref(
        `zapupiOrders/${orderId}`
      ).update({
        gatewayOrderId: String(
          gatewayResponse.order_id || orderId
        ),
        paymentUrl
      });

      return res.json({
        success: true,
        order_id: orderId,
        payment_url: paymentUrl,
        amount,
        gst_amount: gstAmount,
        credit_amount: creditAmount
      });

    } catch (error) {

      console.error(
        'Create order error:',
        error.message
      );

      return errorResponse(
        res,
        500,
        error.message || 'Unable to create payment order'
      );
    }
  }
);


// ==========================================
// CHECK PAYMENT STATUS
// ==========================================

app.get(
  '/api/payments/:orderId/status',
  authenticate,
  async (req, res) => {

    try {

      const orderId = req.params.orderId;

      if (!/^ZP[0-9A-Z]+$/i.test(orderId)) {
        return errorResponse(
          res,
          400,
          'Invalid order ID'
        );
      }

      const snap = await db.ref(
        `zapupiOrders/${orderId}`
      ).get();

      if (!snap.exists()) {
        return errorResponse(
          res,
          404,
          'Order not found'
        );
      }

      if (snap.val().uid !== req.user.uid) {
        return errorResponse(
          res,
          403,
          'Access denied'
        );
      }

      const result = await processOrder(orderId);

      return res.json(result);

    } catch (error) {

      console.error(
        'Status error:',
        error.message
      );

      return errorResponse(
        res,
        502,
        'Payment verification unavailable'
      );
    }
  }
);


// ==========================================
// SECURE USER WITHDRAWAL REQUEST
// ==========================================

app.post(
  '/api/withdrawals/request',
  authenticate,
  async (req, res) => {

    let walletRef;
    let deductedAmount = 0;
    let walletBefore = null;

    try {

      const uid = req.user.uid;

      const amount = Number(req.body.amount);

      const upiId = String(
        req.body.upiId || ''
      ).trim();

      const method = String(
        req.body.method || ''
      ).trim();

      if (
        !Number.isFinite(amount) ||
        amount < 1 ||
        amount > 100000 ||
        Math.round(amount * 100) !== amount * 100
      ) {
        return errorResponse(
          res,
          400,
          'Enter a valid withdrawal amount'
        );
      }

      if (
        !/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)
      ) {
        return errorResponse(
          res,
          400,
          'Enter a valid UPI ID'
        );
      }

      if (
        !['Phone Pay', 'Paytm'].includes(method)
      ) {
        return errorResponse(
          res,
          400,
          'Unsupported withdrawal method'
        );
      }

      const settingsSnap = await db.ref(
        'appSettings/minWithdraw'
      ).get();

      const minWithdraw = Number(
        settingsSnap.val() || 10
      );

      if (amount < minWithdraw) {
        return errorResponse(
          res,
          400,
          `Minimum withdrawal is ₹${minWithdraw}`
        );
      }

      walletRef = db.ref(
        `users/${uid}`
      );

      const profileCheck = await walletRef.get();

      const profileCheckValue = profileCheck.val();

      console.info('[withdrawal-check]', {

        uidPrefix: String(uid).slice(0, 8),

        profileExists: profileCheck.exists(),

        profileIsObject:
          !!profileCheckValue &&
          typeof profileCheckValue === 'object',

        winningCash:
          profileCheckValue &&
          profileCheckValue.winningCash,

        balance:
          profileCheckValue &&
          profileCheckValue.balance,

        requestedAmount: amount,

        databaseProject:
          serviceAccount.project_id || 'unknown'
      });

      const walletTx = await walletRef.transaction(profile => {

        if (
          !profile ||
          typeof profile !== 'object' ||
          Array.isArray(profile)
        ) {
          return;
        }

        const winningCash = Number(
          profile.winningCash || 0
        );

        const balance = Number(
          profile.balance || 0
        );

        if (
          !Number.isFinite(winningCash) ||
          winningCash < amount ||
          !Number.isFinite(balance) ||
          balance < amount
        ) {
          return;
        }

        walletBefore = {
          winningCash,
          balance
        };

        profile.winningCash = roundMoney(
          winningCash - amount
        );

        profile.balance = roundMoney(
          balance - amount
        );

        return profile;
      });

      if (!walletTx.committed) {

        const latest =
          walletTx.snapshot &&
          walletTx.snapshot.val();

        console.error('[withdrawal-rejected]', {

          uidPrefix: String(uid).slice(0, 8),

          profileExists: !!latest,

          winningCash:
            latest && latest.winningCash,

          balance:
            latest && latest.balance,

          requestedAmount: amount,

          databaseProject:
            serviceAccount.project_id || 'unknown'
        });

        return errorResponse(
          res,
          400,
          'Withdrawal wallet check failed. Please contact support with the latest server log.'
        );
      }

      deductedAmount = amount;

      const gstPercent = 2.5;

      const gstAmount = roundMoney(
        amount * gstPercent / 100
      );

      const netAmount = roundMoney(
        amount - gstAmount
      );

      const withdrawalRef = db.ref(
        'withdrawals'
      ).push();

      const transactionRef = db.ref(
        `transactions/${uid}`
      ).push();

      const now =
        admin.database.ServerValue.TIMESTAMP;

      const profile =
        walletTx.snapshot.val() || {};

      const updates = {};

      updates[
        `withdrawals/${withdrawalRef.key}`
      ] = {

        userId: uid,

        userName: String(
          profile.displayName ||
          req.user.name ||
          req.user.email ||
          'User'
        ).slice(0, 100),

        userEmail: String(
          req.user.email || 'N/A'
        ).slice(0, 150),

        amount: netAmount,

        requestedAmount: amount,

        gstPercent,

        gstAmount,

        netAmount,

        method: 'UPI',

        methodDetails: {
          methodName: 'UPI',
          providerName: method,
          accountInfo: upiId,
          upiId
        },

        walletDeducted: true,

        status: 'pending',

        requestTimestamp: now
      };

      updates[
        `transactions/${uid}/${transactionRef.key}`
      ] = {

        type: 'withdraw_request',

        amount: -amount,

        description:
          `Withdrawal request via ${method} | Net ₹${netAmount.toFixed(2)} (fee ₹${gstAmount.toFixed(2)})`,

        timestamp: now,

        withdrawalId: withdrawalRef.key,

        requestedAmount: amount,

        gstPercent,

        gstAmount,

        netAmount
      };

      try {

        await db.ref().update(updates);

      } catch (writeError) {

        // Refund wallet if withdrawal record could not be saved.
        await walletRef.transaction(profileNow => {

          if (!profileNow) return;

          profileNow.winningCash = roundMoney(
            Number(profileNow.winningCash || 0) + amount
          );

          profileNow.balance = roundMoney(
            Number(profileNow.balance || 0) + amount
          );

          return profileNow;
        });

        deductedAmount = 0;

        throw writeError;
      }

      return res.json({

        success: true,

        withdrawalId: withdrawalRef.key,

        requestedAmount: amount,

        gstAmount,

        netAmount,

        winningCash: Number(
          profile.winningCash || 0
        ),

        balance: Number(
          profile.balance || 0
        )
      });

    } catch (error) {

      console.error(
        'Create withdrawal request error:',
        error.message
      );

      return errorResponse(
        res,
        500,
        'Unable to submit withdrawal request. Please try again.'
      );
    }
  }
);
// ==========================================
// VERIFY DESIGNATED ADMIN
// ==========================================

async function requireDesignatedAdmin(req, res, next) {
  try {
    const adminSnap = await db.ref(
      'adminConfig/adminUid'
    ).get();

    const designatedUid = adminSnap.val();

    if (
      !designatedUid ||
      req.user.uid !== designatedUid
    ) {
      return errorResponse(
        res,
        403,
        'Admin access required'
      );
    }

    next();

  } catch (error) {

    console.error(
      'Admin authorization lookup failed:',
      error.message
    );

    return errorResponse(
      res,
      503,
      'Admin authorization unavailable'
    );
  }
}


// ==========================================
// ADMIN PAYOUT API
// ==========================================

app.post(
  '/api/payouts/withdraw',
  authenticate,
  requireDesignatedAdmin,
  async (req, res) => {

    let withdrawalRef;
    let withdrawalId = '';
    let payoutKey = '';
    let claimed = false;

    try {

      withdrawalId = String(
        req.body.withdrawalId || ''
      ).trim();

      if (
        !/^[A-Za-z0-9_-]{5,100}$/.test(withdrawalId)
      ) {
        return errorResponse(
          res,
          400,
          'Valid withdrawal ID is required'
        );
      }

      if (
        !process.env.PAYOUT_API_URL ||
        !process.env.PAYOUT_API_KEY
      ) {
        return errorResponse(
          res,
          501,
          'Payout gateway credentials are not configured on server'
        );
      }

      let payoutUrl;

      try {

        payoutUrl = new URL(
          process.env.PAYOUT_API_URL
        );

        if (payoutUrl.protocol !== 'https:') {
          throw new Error('HTTPS required');
        }

      } catch (_) {

        return errorResponse(
          res,
          500,
          'Payout gateway URL configuration is invalid'
        );
      }

      withdrawalRef = db.ref(
        `withdrawals/${withdrawalId}`
      );

      const withdrawalSnap =
        await withdrawalRef.get();

      if (!withdrawalSnap.exists()) {
        return errorResponse(
          res,
          404,
          'Withdrawal request not found'
        );
      }

      const withdrawal =
        withdrawalSnap.val() || {};

      if (
        withdrawal.status !== 'pending' ||
        withdrawal.walletDeducted !== true
      ) {
        return errorResponse(
          res,
          409,
          'Withdrawal is not eligible for payout'
        );
      }

      if (
        !withdrawal.userId ||
        typeof withdrawal.userId !== 'string'
      ) {
        return errorResponse(
          res,
          400,
          'Withdrawal owner is invalid'
        );
      }

      const amount = Number(
        withdrawal.netAmount ?? withdrawal.amount
      );

      const storedAmount = Number(
        withdrawal.amount
      );

      if (
        !Number.isFinite(amount) ||
        amount < 1 ||
        amount > 100000 ||
        !Number.isFinite(storedAmount) ||
        Math.abs(amount - storedAmount) > 0.009
      ) {
        return errorResponse(
          res,
          400,
          'Stored withdrawal amount is invalid'
        );
      }

      const methodDetails =
        withdrawal.methodDetails || {};

      const upiId = String(
        methodDetails.upiId ||
        methodDetails.accountInfo ||
        ''
      ).trim();

      if (
        String(
          methodDetails.methodName ||
          withdrawal.method ||
          ''
        ).toLowerCase().includes('upi')
      ) {

        if (
          !/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)
        ) {
          return errorResponse(
            res,
            400,
            'Stored UPI ID is invalid'
          );
        }

      } else {

        return errorResponse(
          res,
          400,
          'Only verified UPI payout details are supported'
        );
      }

      payoutKey = `WD_${withdrawalId}`;

      const claimRef = db.ref(
        `payoutProcessedWithdrawals/${withdrawalId}`
      );

      const claimResult =
        await claimRef.transaction(current => {

          if (current) return;

          return {
            withdrawalId,
            userId: withdrawal.userId,
            amount: roundMoney(amount),
            status: 'processing',
            initiatedBy: req.user.uid,
            claimedAt:
              admin.database.ServerValue.TIMESTAMP
          };
        });

      if (!claimResult.committed) {
        return errorResponse(
          res,
          409,
          'This withdrawal payout has already been initiated'
        );
      }

      claimed = true;

      const lockResult =
        await withdrawalRef.transaction(current => {

          if (
            !current ||
            current.status !== 'pending' ||
            current.walletDeducted !== true
          ) {
            return;
          }

          current.status = 'processing';
          current.payoutTransferId = payoutKey;
          current.payoutInitiatedAt =
            admin.database.ServerValue.TIMESTAMP;

          current.processedBy = req.user.uid;

          return current;
        });

      if (!lockResult.committed) {

        await claimRef.remove();

        claimed = false;

        return errorResponse(
          res,
          409,
          'Withdrawal is already being processed'
        );
      }

      const headers = {
        'Content-Type': 'application/json',
        'Authorization':
          `Bearer ${process.env.PAYOUT_API_KEY}`
      };

      if (process.env.PAYOUT_CLIENT_ID) {
        headers['X-Client-Id'] =
          process.env.PAYOUT_CLIENT_ID;
      }

      if (process.env.PAYOUT_SECRET_KEY) {
        headers['X-Client-Secret'] =
          process.env.PAYOUT_SECRET_KEY;
      }

      let payoutResponse;

      try {

        payoutResponse = await fetch(
          payoutUrl.toString(),
          {
            method: 'POST',
            headers,

            body: JSON.stringify({
              transfer_id: payoutKey,
              order_id: payoutKey,
              uid: withdrawal.userId,
              amount: roundMoney(amount),
              upi_id: upiId,
              vpa: upiId,
              method: 'UPI',
              remark:
                `Tournament withdrawal ${withdrawalId}`
            }),

            signal: AbortSignal.timeout(15000)
          }
        );

      } catch (networkError) {

        await claimRef.update({
          status: 'unknown',
          lastErrorAt:
            admin.database.ServerValue.TIMESTAMP
        });

        await withdrawalRef.update({
          payoutStatus: 'unknown',
          updatedAt:
            admin.database.ServerValue.TIMESTAMP
        });

        return errorResponse(
          res,
          202,
          'Payout result is pending provider verification; do not retry this withdrawal'
        );
      }

      const payoutData =
        await payoutResponse.json().catch(() => ({}));

      if (
        !payoutResponse.ok ||
        payoutData.success === false ||
        String(
          payoutData.status || ''
        ).toLowerCase() === 'error'
      ) {

        await claimRef.update({
          status: 'review_required',
          providerMessage:
            String(
              payoutData.message || ''
            ).slice(0, 250)
        });

        await withdrawalRef.update({
          payoutStatus: 'review_required',
          updatedAt:
            admin.database.ServerValue.TIMESTAMP
        });

        return errorResponse(
          res,
          502,
          'Payout could not be confirmed. Manual provider reconciliation is required'
        );
      }

      const rawStatus = String(
        payoutData.status ||
        payoutData.data?.status ||
        'pending'
      ).toLowerCase();

      const normalizedStatus = [
        'success',
        'successful',
        'completed',
        'complete',
        'paid'
      ].includes(rawStatus)

        ? 'completed'

        : [
            'failed',
            'failure',
            'rejected',
            'cancelled',
            'canceled'
          ].includes(rawStatus)

          ? 'failed'

          : 'processing';

      const utr = String(
        payoutData.utr ||
        payoutData.data?.utr ||
        payoutData.rrn ||
        payoutData.data?.rrn ||
        ''
      ).slice(0, 100);

      await Promise.all([

        claimRef.update({
          status: normalizedStatus,
          utr,

          providerReference: String(
            payoutData.payout_id ||
            payoutData.reference_id ||
            ''
          ).slice(0, 100),

          updatedAt:
            admin.database.ServerValue.TIMESTAMP
        }),

        withdrawalRef.update({

          status: normalizedStatus,

          payoutStatus: normalizedStatus,

          utr,

          payoutReference: String(
            payoutData.payout_id ||
            payoutData.reference_id ||
            ''
          ).slice(0, 100),

          updatedAt:
            admin.database.ServerValue.TIMESTAMP,

          ...(normalizedStatus === 'completed'
            ? {
                completedAt:
                  admin.database.ServerValue.TIMESTAMP
              }
            : {})
        })
      ]);

      return res.json({
        success: true,
        status: normalizedStatus,
        utr
      });

    } catch (error) {

      console.error(
        'Payout withdraw error:',
        error.message
      );

      if (claimed && withdrawalRef) {

        try {

          await withdrawalRef.update({
            payoutStatus: 'review_required',
            updatedAt:
              admin.database.ServerValue.TIMESTAMP
          });

        } catch (_) {}
      }

      return errorResponse(
        res,
        500,
        'Unable to process payout; check provider status before retrying'
      );
    }
  }
);


// ==========================================
// ZAPUPI WEBHOOK
// ==========================================

app.post(
  '/api/zapupi/webhook',
  async (req, res) => {

    const orderId = String(
      req.body.order_id ||
      req.body.orderId ||
      ''
    );

    if (
      !/^ZP[0-9]{13}[A-F0-9]{10}$/i.test(orderId)
    ) {
      return res.status(200).json({
        status: 'ok'
      });
    }

    try {

      const snap = await db.ref(
        `zapupiOrders/${orderId}`
      ).get();

      if (snap.exists()) {

        await processOrder(orderId);

      } else {

        console.warn(
          'Webhook received for unknown orderId:',
          orderId
        );
      }

    } catch (error) {

      console.error(
        'Webhook error:',
        error.message
      );
    }

    return res.status(200).json({
      status: 'ok'
    });
  }
);


// ==========================================
// GLOBAL ERROR HANDLER
// ==========================================

app.use((err, req, res, next) => {

  if (res.headersSent) {
    return next(err);
  }

  if (
    err &&
    err.message === 'Origin not allowed'
  ) {
    return errorResponse(
      res,
      403,
      'Origin not allowed'
    );
  }

  console.error(
    'Unhandled request error:',
    err && err.message
      ? err.message
      : 'Unknown error'
  );

  return errorResponse(
    res,
    500,
    'Internal server error'
  );
});


// ==========================================
// START SERVER
// ==========================================

const PORT = process.env.PORT || 8080;

app.listen(PORT, () => {

  console.log(
    `ZapUPI backend running on port ${PORT}`
  );

});
