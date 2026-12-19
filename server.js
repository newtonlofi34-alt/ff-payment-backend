
"use strict";

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const admin = require("firebase-admin");
const Razorpay = require("razorpay");

const app = express();

const PORT = Number(process.env.PORT || 8080);
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "claszon-82e0a";
const DATABASE_URL =
  process.env.FIREBASE_DATABASE_URL ||
  "https://claszon-82e0a-default-rtdb.firebaseio.com";

const FRONTEND_ORIGINS = [
  "https://claszon-82e0a.web.app",
  "https://claszon-82e0a.firebaseapp.com",
  ...(process.env.FRONTEND_ORIGINS || "")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean)
];

const KEY_ID = process.env.RAZORPAY_KEY_ID;
const KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;

const RAZORPAY_ENABLED = Boolean(KEY_ID && KEY_SECRET);

let razorpay = null;

/* ================= FIREBASE INITIALIZATION ================= */

if (!admin.apps.length) {
  let credential;

  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );

    credential = admin.credential.cert(serviceAccount);
  } else {
    credential = admin.credential.applicationDefault();
  }

  admin.initializeApp({
    credential,
    projectId: PROJECT_ID,
    databaseURL: DATABASE_URL
  });
}

const db = admin.database();

/* ================= RAZORPAY INITIALIZATION ================= */

if (RAZORPAY_ENABLED) {
  razorpay = new Razorpay({
    key_id: KEY_ID,
    key_secret: KEY_SECRET
  });
}

/* ================= SECURITY ================= */

app.use(helmet());

app.use(cors({
  origin(origin, callback) {
    if (!origin || FRONTEND_ORIGINS.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("CORS origin not allowed"));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: [
    "Content-Type",
    "Authorization"
  ]
}));

app.use(express.json({ limit: "1mb" }));

/* ================= AUTHENTICATION ================= */

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Authentication token required"
      });
    }

    const token = header.slice(7).trim();

    req.user = await admin.auth().verifyIdToken(token);

    next();

  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired login session"
    });
  }
}

/* ================= HEALTH CHECK ================= */

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "Claszon Razorpay Backend Running",
    project: PROJECT_ID,
    razorpayEnabled: RAZORPAY_ENABLED
  });
});

app.get("/health", (req, res) => {
  res.json({
    success: true,
    project: PROJECT_ID,
    database: "Realtime Database",
    razorpayEnabled: RAZORPAY_ENABLED,
    timestamp: new Date().toISOString()
  });
});

/* ================= HELPERS ================= */

function validateAmount(value) {
  const amount = Number(value);

  if (
    !Number.isFinite(amount) ||
    amount < 10 ||
    amount > 1000 ||
    Math.round(amount * 100) !== amount * 100
  ) {
    return null;
  }

  return amount;
}

function verifySignature(orderId, paymentId, signature) {
  const expected = crypto
    .createHmac("sha256", KEY_SECRET)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  const actualBuffer = Buffer.from(String(signature), "hex");
  const expectedBuffer = Buffer.from(expected, "hex");

  return (
    actualBuffer.length === expectedBuffer.length &&
    crypto.timingSafeEqual(expectedBuffer, actualBuffer)
  );
}

/* ================= WALLET CREDIT ================= */

// Balance and credited-order marker are changed
// together in one RTDB transaction.

async function creditWalletOnce(uid, orderId, amount) {
  const userRef = db.ref(`users/${uid}`);

  const result = await userRef.transaction(current => {
    if (!current || typeof current !== "object") {
      return;
    }

    if (!current.creditedRazorpayOrders) {
      current.creditedRazorpayOrders = {};
    }

    if (current.creditedRazorpayOrders[orderId] === true) {
      return current;
    }

    const oldBalance = Number(current.balance || 0);

    if (!Number.isFinite(oldBalance) || oldBalance < 0) {
      return;
    }

    current.balance = Number((oldBalance + amount).toFixed(2));

    current.creditedRazorpayOrders[orderId] = true;

    return current;
  });

  if (!result.committed) {
    throw new Error(
      "Wallet credit transaction failed. Contact support."
    );
  }

  return {
    alreadyCredited:
      result.snapshot.val()?.creditedRazorpayOrders?.[orderId] === true
  };
}

/* ================= PAYMENT VERIFICATION ================= */

async function finalizePayment(orderId, paymentId, signature) {
  const orderRef = db.ref(`razorpayOrders/${orderId}`);

  const orderSnapshot = await orderRef.get();

  if (!orderSnapshot.exists()) {
    throw new Error("Razorpay order not found");
  }

  const order = orderSnapshot.val();

  if (!order.uid || !order.amount) {
    throw new Error("Invalid stored payment order");
  }

  if (!verifySignature(orderId, paymentId, signature)) {
    throw new Error("Invalid Razorpay payment signature");
  }

  if (
    order.paymentId &&
    order.paymentId !== paymentId
  ) {
    throw new Error("Payment ID does not match this order");
  }

  const payment = await razorpay.payments.fetch(paymentId);

  if (
    payment.order_id !== orderId ||
    Number(payment.amount) !== Math.round(order.amount * 100) ||
    payment.currency !== "INR"
  ) {
    throw new Error("Payment details do not match the order");
  }

  // Only captured payments can credit the wallet.
  if (payment.status !== "captured") {
    return {
      success: false,
      payment_status: payment.status || "pending",
      message: "Payment is not captured yet"
    };
  }

  if (payment.captured !== true) {
    return {
      success: false,
      payment_status: "pending",
      message: "Payment capture is pending"
    };
  }

  const creditResult = await creditWalletOnce(
    order.uid,
    orderId,
    Number(order.amount)
  );

  await orderRef.update({
    paymentStatus: "success",
    paymentId,
    credited: true,
    updatedAt: Date.now()
  });

  return {
    success: true,
    payment_status: "success",
    amount: order.amount,
    alreadyCredited: creditResult.alreadyCredited
  };
}

/* ================= CREATE RAZORPAY ORDER ================= */

app.post(
  "/api/payments/create-order",
  requireAuth,
  async (req, res) => {
    try {
      if (!RAZORPAY_ENABLED || !razorpay) {
        return res.status(503).json({
          success: false,
          message: "Razorpay credentials are not configured"
        });
      }

      const amount = validateAmount(req.body.amount);

      if (amount === null) {
        return res.status(400).json({
          success: false,
          message: "Recharge amount must be between ₹10 and ₹1000"
        });
      }

      const uid = req.user.uid;

      const userSnapshot = await db.ref(`users/${uid}`).get();

      if (!userSnapshot.exists()) {
        return res.status(404).json({
          success: false,
          message: "User profile not found"
        });
      }

      const receipt =
        "CLZ" + Date.now() + crypto.randomBytes(4).toString("hex");

      const rzOrder = await razorpay.orders.create({
        amount: Math.round(amount * 100),
        currency: "INR",
        receipt,
        notes: {
          app: "Claszon",
          firebaseUid: uid
        }
      });

      await db.ref(`razorpayOrders/${rzOrder.id}`).set({
        uid,
        amount,
        currency: "INR",
        orderId: rzOrder.id,
        paymentStatus: "pending",
        credited: false,
        createdAt: Date.now()
      });

      return res.status(201).json({
        success: true,
        order_id: rzOrder.id,
        key_id: KEY_ID,
        amount: rzOrder.amount,
        currency: rzOrder.currency,
        name: "Claszon",
        description: "Wallet Recharge"
      });

    } catch (error) {
      console.error("CREATE ORDER ERROR:", error);

      return res.status(500).json({
        success: false,
        message: error.message || "Could not create Razorpay order"
      });
    }
  }
);

/* ================= VERIFY PAYMENT ================= */

app.post(
  "/api/payments/verify",
  requireAuth,
  async (req, res) => {
    try {
      if (!RAZORPAY_ENABLED) {
        return res.status(503).json({
          success: false,
          message: "Razorpay is not configured"
        });
      }

      const {
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature
      } = req.body || {};

      if (
        !razorpay_order_id ||
        !razorpay_payment_id ||
        !razorpay_signature
      ) {
        return res.status(400).json({
          success: false,
          message: "Missing payment verification details"
        });
      }

      const snapshot = await db
        .ref(`razorpayOrders/${razorpay_order_id}`)
        .get();

      if (
        !snapshot.exists() ||
        snapshot.val().uid !== req.user.uid
      ) {
        return res.status(403).json({
          success: false,
          message: "Payment order does not belong to this user"
        });
      }

      const result = await finalizePayment(
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature
      );

      return res.status(result.success ? 200 : 202).json(result);

    } catch (error) {
      console.error("PAYMENT VERIFY ERROR:", error);

      return res.status(400).json({
        success: false,
        payment_status: "pending",
        message: error.message || "Payment verification failed"
      });
    }
  }
);

/* ================= CHECK PAYMENT STATUS ================= */

app.get(
  "/api/payments/:orderId/status",
  requireAuth,
  async (req, res) => {
    try {
      if (!RAZORPAY_ENABLED || !razorpay) {
        return res.status(503).json({
          success: false,
          message: "Razorpay is not configured"
        });
      }

      const orderId = String(req.params.orderId || "");

      const orderRef = db.ref(`razorpayOrders/${orderId}`);
      const snapshot = await orderRef.get();

      if (!snapshot.exists()) {
        return res.status(404).json({
          success: false,
          message: "Payment order not found"
        });
      }

      const order = snapshot.val();

      if (order.uid !== req.user.uid) {
        return res.status(403).json({
          success: false,
          message: "You cannot access this payment order"
        });
      }

      if (order.paymentStatus === "success") {
        return res.json({
          success: true,
          payment_status: "success",
          amount: order.amount
        });
      }

      const payments = await razorpay.orders.fetchPayments(orderId);

      const capturedPayment = (payments.items || []).find(
        p => p.status === "captured" &&
             Number(p.amount) === Math.round(order.amount * 100)
      );

      if (capturedPayment) {
        const result = await finalizePayment(
          orderId,
          capturedPayment.id,
          crypto
            .createHmac("sha256", KEY_SECRET)
            .update(`${orderId}|${capturedPayment.id}`)
            .digest("hex")
        );

        return res.status(result.success ? 200 : 202).json(result);
      }

      return res.status(202).json({
        success: true,
        payment_status: "pending",
        message: "Payment is not captured yet"
      });

    } catch (error) {
      console.error("PAYMENT STATUS ERROR:", error);

      return res.status(500).json({
        success: false,
        message: error.message || "Could not check payment status"
      });
    }
  }
);

/* ================= ERROR HANDLER ================= */

app.use((err, req, res, next) => {
  console.error("SERVER ERROR:", err.message);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({
    success: false,
    message: err.message || "Internal server error"
  });
});

/* ================= START SERVER ================= */

app.listen(PORT, () => {
  console.log("--------------------------------");
  console.log("CLASZON PAYMENT BACKEND RUNNING");
  console.log("Port:", PORT);
  console.log("Firebase:", PROJECT_ID);
  console.log("Database: Realtime Database");
  console.log("Razorpay Enabled:", RAZORPAY_ENABLED);
  console.log("--------------------------------");
});
