/* =========================================
SECURE TOURNAMENT JOIN - SERVER SIDE
========================================= */

app.post(
'/api/tournaments/:tournamentId/join',
authenticate,
async (req, res) => {

const uid = req.user.uid;
const tournamentId = String(req.params.tournamentId || '').trim();
const username = String(req.body.username || '').trim();
const gameUid = String(req.body.gameUid || '').trim();

const teammates = Array.isArray(req.body.teammates)
  ? req.body.teammates
  : [];

const selectedSlots = Array.isArray(req.body.selectedSlots)
  ? [...new Set(req.body.selectedSlots.map(x => String(x).trim()))]
  : [];

if (!/^[A-Za-z0-9_-]{1,128}$/.test(tournamentId)) {
  return errorResponse(res, 400, 'Invalid tournament ID');
}

if (
  username.length < 1 ||
  username.length > 60 ||
  !/^\d{6,15}$/.test(gameUid)
) {
  return errorResponse(res, 400, 'Invalid player username or Free Fire UID');
}

if (
  teammates.length > 9 ||
  teammates.some(p =>
    !p ||
    typeof p.username !== 'string' ||
    p.username.trim().length < 1 ||
    p.username.trim().length > 60 ||
    !/^\d{6,15}$/.test(String(p.gameUid || ''))
  )
) {
  return errorResponse(res, 400, 'Invalid teammate details');
}

if (
  selectedSlots.length > 10 ||
  selectedSlots.some(x => !/^[A-Za-z0-9_-]{1,40}$/.test(x))
) {
  return errorResponse(res, 400, 'Invalid selected slots');
}

const userRef = db.ref(`users/${uid}`);
const tournamentRef = db.ref(`tournaments/${tournamentId}`);

let chargedAmount = 0;
let walletCharged = false;

try {

  // 1. Check tournament
  const tournamentSnap = await tournamentRef.get();

  if (!tournamentSnap.exists()) {
    return errorResponse(res, 404, 'Tournament not found');
  }

  const initialTournament = tournamentSnap.val() || {};

  if (initialTournament.status !== 'upcoming') {
    return errorResponse(res, 409, 'Tournament is not open for joining');
  }

  // 2. Validate team size
  const slotConfig = initialTournament.slotConfig || {};

  const teamSize = slotConfig.type === 'team'
    ? Math.max(1, Math.min(10, Number(slotConfig.slotsPerEntry) || 1))
    : 1;

  if (teammates.length !== teamSize - 1) {
    return errorResponse(
      res,
      400,
      'Team details do not match tournament team size'
    );
  }

  // 3. Validate entry fee
  const entryFee = Number(initialTournament.entryFee || 0);

  if (
    !Number.isFinite(entryFee) ||
    entryFee < 0 ||
    entryFee > 100000
  ) {
    return errorResponse(res, 400, 'Tournament entry fee is invalid');
  }

  chargedAmount = Number((entryFee * teamSize).toFixed(2));

  // 4. Validate slots
  const slotsEnabled =
    slotConfig.type && slotConfig.type !== 'disabled';

  if (slotsEnabled) {
    const requiredSlots = Math.max(
      1,
      Math.min(10, Number(slotConfig.slotsPerEntry) || 1)
    );

    if (selectedSlots.length !== requiredSlots) {
      return errorResponse(
        res,
        400,
        `Select exactly ${requiredSlots} slot(s)`
      );
    }

  } else if (selectedSlots.length > 0) {
    return errorResponse(
      res,
      400,
      'Slots are not enabled for this tournament'
    );
  }

  // 5. Deduct wallet safely
  const walletTx = await userRef.transaction(profile => {

    if (!profile || typeof profile !== 'object') {
      return;
    }

    const joined = profile.joinedTournaments || {};

    if (joined[tournamentId]) {
      return;
    }

    const balance = Number(profile.balance || 0);

    if (
      !Number.isFinite(balance) ||
      balance < chargedAmount
    ) {
      return;
    }

    profile.balance = Number(
      (balance - chargedAmount).toFixed(2)
    );

    profile.joinedTournaments = joined;
    profile.joinedTournaments[tournamentId] = true;

    profile.username = username;
    profile.gameUid = gameUid;

    return profile;
  });

  if (!walletTx.committed) {

    const latestSnap = await userRef.get();
    const profile = latestSnap.val() || {};

    if (
      profile.joinedTournaments &&
      profile.joinedTournaments[tournamentId]
    ) {
      return errorResponse(
        res,
        409,
        'You have already joined this tournament'
      );
    }

    const balance = Number(profile.balance || 0);

    if (!Number.isFinite(balance) || balance < chargedAmount) {
      return errorResponse(res, 400, 'INSUFFICIENT_BALANCE');
    }

    return errorResponse(
      res,
      409,
      'Wallet update could not be completed'
    );
  }

  walletCharged = true;

  // 6. Register player and reserve slots atomically
  let joinFailure = '';

  const registration = {
    joinedAt: admin.database.ServerValue.TIMESTAMP,
    username,
    gameUid,
    teammates
  };

  if (selectedSlots.length) {
    registration.slots = selectedSlots;
  }

  const tournamentTx = await tournamentRef.transaction(t => {

    joinFailure = '';

    if (!t || t.status !== 'upcoming') {
      joinFailure = 'Tournament is closed';
      return;
    }

    t.registeredPlayers = t.registeredPlayers || {};

    if (t.registeredPlayers[uid]) {
      joinFailure = 'You have already joined this tournament';
      return;
    }

    const count = Object.keys(t.registeredPlayers).length;
    const maxPlayers = Number(t.maxPlayers || 0);

    if (maxPlayers > 0 && count >= maxPlayers) {
      joinFailure = 'Tournament is full';
      return;
    }

    t.slots = t.slots || {};

    for (const slot of selectedSlots) {
      if (t.slots[slot]) {
        joinFailure = `Slot ${slot} is no longer available`;
        return;
      }
    }

    t.registeredPlayers[uid] = registration;

    for (const slot of selectedSlots) {
      t.slots[slot] = uid;
    }

    return t;

  }, undefined, false);

  // 7. Refund if registration fails
  if (!tournamentTx.committed) {

    const refundTx = await userRef.transaction(profile => {

      if (!profile || typeof profile !== 'object') {
        return;
      }

      const joined = profile.joinedTournaments || {};

      if (!joined[tournamentId]) {
        return profile;
      }

      delete joined[tournamentId];

      profile.joinedTournaments = joined;

      profile.balance = Number(
        (Number(profile.balance || 0) + chargedAmount).toFixed(2)
      );

      return profile;
    });

    if (!refundTx.committed) {
      console.error(
        'CRITICAL: Tournament join refund failed',
        { uid, tournamentId, chargedAmount }
      );

      return errorResponse(
        res,
        500,
        'Registration failed. Wallet refund requires admin review.'
      );
    }

    walletCharged = false;

    return errorResponse(
      res,
      409,
      joinFailure || 'Tournament registration failed; wallet refunded'
    );
  }

  // 8. Save transaction history
  try {

    const transactionRef = db
      .ref(`transactions/${uid}`)
      .push();

    await transactionRef.set({
      type: 'tournament_join',
      amount: -chargedAmount,
      description: `Joined: ${initialTournament.name || 'Tournament'}`,
      timestamp: admin.database.ServerValue.TIMESTAMP,
      details: {
        tournamentId,
        username,
        gameUid
      }
    });

  } catch (historyError) {

    console.error(
      'Tournament join history write failed:',
      historyError.message
    );

  }

  walletCharged = false;

  return res.json({
    success: true,
    tournamentId,
    amountDeducted: chargedAmount,
    message: 'Tournament joined successfully'
  });

} catch (error) {

  console.error('Tournament join endpoint error:', error);

  // 9. Compensating refund after unexpected failure
  if (walletCharged) {

    try {

      const refundTx = await userRef.transaction(profile => {

        if (!profile || typeof profile !== 'object') {
          return;
        }

        const joined = profile.joinedTournaments || {};

        if (!joined[tournamentId]) {
          return profile;
        }

        delete joined[tournamentId];

        profile.joinedTournaments = joined;

        profile.balance = Number(
          (Number(profile.balance || 0) + chargedAmount).toFixed(2)
        );

        return profile;
      });

      if (!refundTx.committed) {
        console.error(
          'CRITICAL: Automatic tournament refund failed',
          { uid, tournamentId, chargedAmount }
        );
      }

    } catch (refundError) {

      console.error(
        'CRITICAL: Tournament refund error:',
        refundError
      );

    }
  }

  return errorResponse(
    res,
    500,
    'Unable to join tournament. Please contact admin if wallet was charged.'
  );
}

}
);
