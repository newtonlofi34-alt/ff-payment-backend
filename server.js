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

const GST_RATE = 0.025;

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
  const paidAmount = payment.amount !== undefined && payment.amount !== null && payment.amount !== ''
    ? Number(payment.amount)
    : expectedAmount;

  if (!Number.isFinite(expectedAmount) || expectedAmount <= 0 ||
      !Number.isFinite(paidAmount) || Math.abs(paidAmount - expectedAmount) > 0.009) {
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

  if (!Number.isFinite(gstAmount) || gstAmount < 0 ||
      !Number.isFinite(netCreditAmount) || netCreditAmount <= 0 ||
      Math.abs(roundMoney(netCreditAmount + gstAmount) - roundMoney(paidAmount)) > 0.01) {
    throw new Error('Invalid recharge calculation');
  }

  const userRef = db.ref(`users/${order.uid}`);
  const markerKey = crypto.createHash('sha256').update(String(orderId)).digest('hex');
  let alreadyCredited = false;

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
// Tournament Join API — keep this AFTER `app`, `db`, and `authenticate` are declared.
app.post('/api/tournaments/:tournamentId/join', authenticate, async (req, res) => {
  const uid = req.user.uid;
  const tournamentId = String(req.params.tournamentId || '').trim();
  const username = String(req.body.username || req.user.name || req.user.email || 'Player').trim().slice(0, 60);
  const gameUid = String(req.body.gameUid || '').trim().slice(0, 30);
  const teammates = Array.isArray(req.body.teammates) ? req.body.teammates : [];
  const selectedSlots = Array.isArray(req.body.selectedSlots)
    ? [...new Set(req.body.selectedSlots.map(x => String(x).trim()).filter(Boolean))]
    : [];

  if (!/^[A-Za-z0-9_-]{1,100}$/.test(tournamentId)) {
    return errorResponse(res, 400, 'Invalid tournament ID');
  }
  if (!username || !gameUid || !/^[0-9]{5,20}$/.test(gameUid)) {
    return errorResponse(res, 400, 'Enter a valid player name and Free Fire UID');
  }
  if (teammates.length > 3 || teammates.some(p => !p || typeof p !== 'object')) {
    return errorResponse(res, 400, 'Invalid teammate details');
  }
  const teamSize = teammates.length + 1;
  const cleanTeammates = teammates.map(p => ({
    username: String(p.username || p.name || '').trim().slice(0, 60),
    gameUid: String(p.gameUid || p.uid || '').trim().slice(0, 30)
  }));
  if (cleanTeammates.some(p => !p.username || !/^[0-9]{5,20}$/.test(p.gameUid))) {
    return errorResponse(res, 400, 'Enter valid teammate names and Free Fire UIDs');
  }

  const tournamentRef = db.ref(`tournaments/${tournamentId}`);
  const userRef = db.ref(`users/${uid}`);
  let chargedAmount = 0;
  let walletDebited = false;
  let registrationCommitted = false;
  let tournamentData = null;

  try {
    const tournamentSnap = await tournamentRef.get();
    if (!tournamentSnap.exists()) return errorResponse(res, 404, 'Tournament not found');
    tournamentData = tournamentSnap.val() || {};
    if (String(tournamentData.status || '').toLowerCase() !== 'upcoming') {
      return errorResponse(res, 400, 'This tournament is not open for joining');
    }

    const entryFee = Number(tournamentData.entryFee || 0);
    if (!Number.isFinite(entryFee) || entryFee < 0) {
      return errorResponse(res, 400, 'Tournament entry fee is invalid');
    }

    // Existing tournament format: entryFee is charged per team member.
    chargedAmount = roundMoney(entryFee * teamSize);

    if (selectedSlots.length && selectedSlots.length !== Number(tournamentData.slotsPerEntry || selectedSlots.length)) {
      return errorResponse(res, 400, 'Select the required number of slots');
    }
    if (new Set(selectedSlots).size !== selectedSlots.length) {
      return errorResponse(res, 400, 'Duplicate slot selection');
    }

    // Read the authenticated user's exact RTDB profile first for clear diagnostics.
    // Wallet balance is read only from users/{verified Firebase UID}; never trust client balance.
    const profileBeforeSnap = await userRef.get();
    const profileBefore = profileBeforeSnap.val();

    if (!profileBeforeSnap.exists() || !profileBefore || typeof profileBefore !== 'object') {
      console.error('[tournament-join] user profile missing', {
        uidPrefix: String(uid).slice(0, 8),
        databaseProject: serviceAccount.project_id || 'unknown'
      });
      return errorResponse(res, 404, 'Wallet profile not found for this login. Please log out and log in again.');
    }

    const observedBalance = Number(profileBefore.balance);

    console.info('[tournament-join-check]', {
      uidPrefix: String(uid).slice(0, 8),
      profileUidMatches: !profileBefore.uid || profileBefore.uid === uid,
      balance: Number.isFinite(observedBalance) ? observedBalance : null,
      entryFee,
      teamSize,
      chargedAmount,
      databaseProject: serviceAccount.project_id || 'unknown'
    });

    if (profileBefore.uid && profileBefore.uid !== uid) {
      return errorResponse(res, 409, 'Login profile UID mismatch. Please log out and log in again.');
    }
    if (!Number.isFinite(observedBalance) || observedBalance < 0) {
      return errorResponse(res, 409, 'Wallet balance data is invalid. Please contact support.');
    }
    if (observedBalance < chargedAmount) {
      return errorResponse(res, 400, `Insufficient wallet balance. Backend sees ₹${roundMoney(observedBalance).toFixed(2)}; required ₹${chargedAmount.toFixed(2)}.`);
    }

    // Debit and duplicate-join marker are committed together on the user record.
    const debitTx = await userRef.transaction(profile => {
      if (!profile || typeof profile !== 'object' || Array.isArray(profile)) return;

      profile.joinedTournaments = profile.joinedTournaments || {};
      profile.tournamentJoinDebits = profile.tournamentJoinDebits || {};

      if (profile.joinedTournaments[tournamentId] || profile.tournamentJoinDebits[tournamentId]) return;

      const balance = Number(profile.balance);
      if (!Number.isFinite(balance) || balance < chargedAmount) return;

      profile.balance = roundMoney(balance - chargedAmount);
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

      if (latest.joinedTournaments?.[tournamentId] || latest.tournamentJoinDebits?.[tournamentId]) {
        return errorResponse(res, 409, 'You have already joined this tournament');
      }

      const latestBalance = Number(latest.balance);

      return errorResponse(res, 409,
        Number.isFinite(latestBalance) && latestBalance < chargedAmount
          ? `Insufficient wallet balance. Current backend balance ₹${roundMoney(latestBalance).toFixed(2)}; required ₹${chargedAmount.toFixed(2)}.`
          : 'Wallet update conflict. Please refresh your wallet and try again.');
    }

    walletDebited = true;

    // Reserve registration and slots atomically within this tournament record.
    const registrationTx = await tournamentRef.transaction(current => {
      if (!current || String(current.status || '').toLowerCase() !== 'upcoming') return;

      current.registeredPlayers = current.registeredPlayers || {};
      current.slots = current.slots || {};

      if (current.registeredPlayers[uid]) return;

      const maxPlayers = Number(current.maxPlayers || 0);
      const registeredCount = Object.keys(current.registeredPlayers).length;

      if (maxPlayers > 0 && registeredCount >= maxPlayers) return;

      if (selectedSlots.length) {
        for (const slot of selectedSlots) {
          const existing = current.slots[slot];
          if (existing && existing !== uid) return;
        }
        for (const slot of selectedSlots) current.slots[slot] = uid;
      }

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
      throw new Error('Tournament is full, slots are unavailable, or registration already exists');
    }

    registrationCommitted = true;

    // Mark the debit completed and write an idempotent transaction history record.
    try {
      await userRef.child(`tournamentJoinDebits/${tournamentId}/status`).set('completed');

      await db.ref(`transactions/${uid}/join_${tournamentId}`).set({
        type: 'tournament_entry',
        amount: -chargedAmount,
        description: `Tournament entry fee - ${String(tournamentData.title || tournamentData.name || tournamentId).slice(0, 100)}`,
        tournamentId,
        timestamp: admin.database.ServerValue.TIMESTAMP
      });
    } catch (ledgerError) {
      // Registration and debit are already committed; do not report a false join failure.
      console.error('Tournament join ledger write error:', ledgerError.message);
    }

    const finalUser = (await userRef.get()).val() || {};

    return res.json({
      success: true,
      status: 'success',
      message: 'Tournament joined successfully',
      tournamentId,
      balance: Number(finalUser.balance || 0),
      amountDeducted: chargedAmount,
      entryFee: chargedAmount
    });

  } catch (error) {
    console.error('Tournament join error:', error.message);

    // Refund only when registration did NOT commit. Refund marker prevents double refunds.
    if (walletDebited && !registrationCommitted) {
      try {
        await userRef.transaction(profile => {
          if (!profile || typeof profile !== 'object') return;

          profile.joinedTournaments = profile.joinedTournaments || {};
          profile.tournamentJoinDebits = profile.tournamentJoinDebits || {};

          const debit = profile.tournamentJoinDebits[tournamentId];

          if (!debit || debit.status === 'refunded') return profile;

          profile.balance = roundMoney(Number(profile.balance || 0) + Number(debit.amount || chargedAmount));

          debit.status = 'refunded';
          debit.refundedAt = Date.now();

          delete profile.joinedTournaments[tournamentId];

          return profile;
        });
      } catch (refundError) {
        console.error('Tournament join refund error:', refundError.message);
      }
    }

    return errorResponse(res, 400, error.message || 'Unable to join tournament');
  }
});


app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});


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

      // Deduction mode: user pays `amount`, 2.5% GST is deducted, `creditAmount` goes to wallet.
      // (Agar GST extra add karna ho toh `gstAmount = roundMoney(amount * GST_RATE)` aur `gatewayAmount = roundMoney(amount + gstAmount)` kar sakte hain.)
      const gstAmount = roundMoney(amount * GST_RATE);
      const creditAmount = roundMoney(amount - gstAmount);
      const gatewayAmount = roundMoney(amount);

      const uid = req.user.uid;

      const orderId =
        'ZP' +
        Date.now() +
        crypto.randomBytes(5).toString('hex').toUpperCase();

      const orderRef = db.ref(`zapupiOrders/${orderId}`);

      await orderRef.set({
        uid,
        amount: gatewayAmount,
        creditAmount,
        gstAmount,
        status: 'creating',
        credited: false,
        createdAt: admin.database.ServerValue.TIMESTAMP
      });

      const payload = {
        zap_key: process.env.ZAPUPI_ZAP_KEY,
        order_id: orderId,
        amount: String(gatewayAmount),
        remark: `Wallet recharge ${uid}`,
        webhook_url: `${BASE_URL}/api/zapupi/webhook`
      };

      if (req.user.phone_number) {
        payload.customer_mobile =
          req.user.phone_number.replace(/\D/g, '').slice(-10);
      }

      if (RETURN_URL) {
        const separator = RETURN_URL.includes('?') ? '&' : '?';

        payload.success_url =
          `${RETURN_URL}${separator}zapupi=success&order_id=${orderId}`;

        payload.failed_url =
          `${RETURN_URL}${separator}zapupi=failed&order_id=${orderId}`;

        payload.timeout_url =
          `${RETURN_URL}${separator}zapupi=pending&order_id=${orderId}`;
      }

      const gateway = await zapupiRequest(CREATE_URL, payload);

      const paymentUrl = gateway.payment_url || gateway.data?.payment_url || '';
      let safePaymentUrl = '';
            try {
        const parsedPaymentUrl = new URL(paymentUrl);
        if (
          parsedPaymentUrl.protocol === 'https:' &&
          (
            parsedPaymentUrl.hostname === 'pay.zapupi.com' ||
            parsedPaymentUrl.hostname.endsWith('.zapupi.com')
          )
        ) {
          safePaymentUrl = parsedPaymentUrl.toString();
        }
      } catch (_) {}

      if (gateway.status !== 'success' || !safePaymentUrl) {
        await orderRef.update({ status: 'failed' });

        return errorResponse(
          res,
          502,
          gateway.message || 'ZapUPI payment link was not received'
        );
      }

      await orderRef.update({
        status: 'pending',
        paymentUrl: safePaymentUrl,
        txnId: String(gateway.txn_id || '').slice(0, 100)
      });

      res.json({
        status: 'success',
        order_id: orderId,
        payment_url: safePaymentUrl,
        paymentUrl: safePaymentUrl,
        gst_amount: gstAmount,
        credit_amount: creditAmount
      });
    } catch (error) {
      console.error('Create order error:', error.message);
      errorResponse(res, 502, 'Unable to create payment order');
    }
  }
);

app.get(
  '/api/payments/:orderId/status',
  authenticate,
  async (req, res) => {
    try {
      const orderId = req.params.orderId;

      if (!/^ZP[0-9A-Z]+$/i.test(orderId)) {
        return errorResponse(res, 400, 'Invalid order ID');
      }

      const snap = await db.ref(`zapupiOrders/${orderId}`).get();

      if (!snap.exists()) {
        return errorResponse(res, 404, 'Order not found');
      }

      if (snap.val().uid !== req.user.uid) {
        return errorResponse(res, 403, 'Access denied');
      }

      const result = await processOrder(orderId);
      res.json(result);
    } catch (error) {
      console.error('Status error:', error.message);
      errorResponse(res, 502, 'Payment verification unavailable');
    }
  }
);


// Secure user withdrawal request: wallet changes are performed only by Admin SDK on the server.
app.post('/api/withdrawals/request', authenticate, async (req, res) => {
  let walletRef;
  let deductedAmount = 0;
  let walletBefore = null;

  try {
    const uid = req.user.uid;
    const amount = Number(req.body.amount);
    const upiId = String(req.body.upiId || '').trim();
    const method = String(req.body.method || '').trim();

    if (
      !Number.isFinite(amount) ||
      amount < 1 ||
      amount > 100000 ||
      Math.round(amount * 100) !== amount * 100
    ) {
      return errorResponse(res, 400, 'Enter a valid withdrawal amount');
    }

    if (!/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)) {
      return errorResponse(res, 400, 'Enter a valid UPI ID');
    }

    if (!['Phone Pay', 'Paytm'].includes(method)) {
      return errorResponse(res, 400, 'Unsupported withdrawal method');
    }

    const settingsSnap = await db.ref('appSettings/minWithdraw').get();
    const minWithdraw = Number(settingsSnap.val() || 10);

    if (amount < minWithdraw) {
      return errorResponse(res, 400, `Minimum withdrawal is ₹${minWithdraw}`);
    }

    walletRef = db.ref(`users/${uid}`);

    // Read once for safe diagnostics. Never log email, UPI ID, tokens, or private keys.
    const profileCheck = await walletRef.get();
    const profileCheckValue = profileCheck.val();

    console.info('[withdrawal-check]', {
      uidPrefix: String(uid).slice(0, 8),
      profileExists: profileCheck.exists(),
      profileIsObject: !!profileCheckValue && typeof profileCheckValue === 'object',
      winningCash: profileCheckValue && profileCheckValue.winningCash,
      balance: profileCheckValue && profileCheckValue.balance,
      requestedAmount: amount,
      databaseProject: serviceAccount.project_id || 'unknown'
    });

    const walletTx = await walletRef.transaction(profile => {
      if (!profile || typeof profile !== 'object' || Array.isArray(profile)) return;

      const winningCash = Number(profile.winningCash || 0);
      const balance = Number(profile.balance || 0);

      if (
        !Number.isFinite(winningCash) ||
        winningCash < amount ||
        !Number.isFinite(balance) ||
        balance < amount
      ) {
        return;
      }

      walletBefore = { winningCash, balance };

      profile.winningCash = roundMoney(winningCash - amount);
      profile.balance = roundMoney(balance - amount);

      return profile;
    });

    if (!walletTx.committed) {
      const latest = walletTx.snapshot && walletTx.snapshot.val();

      console.error('[withdrawal-rejected]', {
        uidPrefix: String(uid).slice(0, 8),
        profileExists: !!latest,
        winningCash: latest && latest.winningCash,
        balance: latest && latest.balance,
        requestedAmount: amount,
        databaseProject: serviceAccount.project_id || 'unknown'
      });

      return errorResponse(
        res,
        400,
        'Withdrawal wallet check failed. Please contact support with the latest server log.'
      );
    }

    deductedAmount = amount;

    const gstPercent = 2.5;
    const gstAmount = roundMoney(amount * gstPercent / 100);
    const netAmount = roundMoney(amount - gstAmount);

    const withdrawalRef = db.ref('withdrawals').push();
    const transactionRef = db.ref(`transactions/${uid}`).push();
    const now = admin.database.ServerValue.TIMESTAMP;
    const profile = walletTx.snapshot.val() || {};

    const updates = {};

    updates[`withdrawals/${withdrawalRef.key}`] = {
      userId: uid,
      userName: String(
        profile.displayName || req.user.name || req.user.email || 'User'
      ).slice(0, 100),
      userEmail: String(req.user.email || 'N/A').slice(0, 150),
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

    updates[`transactions/${uid}/${transactionRef.key}`] = {
      type: 'withdraw_request',
      amount: -amount,
      description: `Withdrawal request via ${method} | Net ₹${netAmount.toFixed(2)} (fee ₹${gstAmount.toFixed(2)})`,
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
      // Compensate the wallet deduction if the request and ledger cannot be saved.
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
      winningCash: Number(profile.winningCash || 0),
      balance: Number(profile.balance || 0)
    });

  } catch (error) {
    console.error('Create withdrawal request error:', error.message);
    return errorResponse(
      res,
      500,
      'Unable to submit withdrawal request. Please try again.'
    );
  }
});
// ============================================
// ZAPUPI WEBHOOK
// ============================================

app.post('/api/zapupi/webhook', async (req, res) => {
  try {
    const orderId = String(
      req.body?.order_id ||
      req.body?.data?.order_id ||
      ''
    ).trim();

    if (!/^ZP[0-9]{13}[A-F0-9]{10}$/i.test(orderId)) {
      return errorResponse(res, 400, 'Invalid webhook order ID');
    }

    // Webhook payload ko directly payment proof nahi maana jayega.
    // Payment status ZapUPI API se dobara verify hoga.
    const result = await processOrder(orderId);

    return res.status(200).json({
      success: true,
      received: true,
      order_id: orderId,
      payment_status: result.payment_status,
      credited: result.credited
    });

  } catch (error) {
    console.error('ZapUPI webhook error:', error.message);

    return res.status(500).json({
      success: false,
      message: 'Webhook processing failed'
    });
  }
});


// ============================================
// GLOBAL ERROR HANDLER
// ============================================

app.use((err, req, res, next) => {
  console.error('Server error:', err.message);

  if (res.headersSent) {
    return next(err);
  }

  if (err.message === 'Origin not allowed') {
    return res.status(403).json({
      success: false,
      message: 'Request origin not allowed'
    });
  }

  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({
      success: false,
      message: 'Invalid JSON request'
    });
  }

  return res.status(500).json({
    success: false,
    message: 'Internal server error'
  });
});


// ============================================
// SERVER START
// ============================================

const PORT = Number(process.env.PORT || 3000);

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Claszon payment backend running on port ${PORT}`);
});
