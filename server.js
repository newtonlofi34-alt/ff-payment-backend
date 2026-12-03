PASTE THIS BLOCK IN server.js BEFORE THE "ERROR HANDLER" SECTION.

/* =========================================
   SECURE TOURNAMENT JOIN (SERVER-SIDE WALLET)
   ========================================= */
app.post('/api/tournaments/:tournamentId/join', authenticate, async (req, res) => {
  const uid = req.user.uid;
  const tournamentId = String(req.params.tournamentId || '').trim();
  const username = String(req.body.username || '').trim();
  const gameUid = String(req.body.gameUid || '').trim();
  const teammates = Array.isArray(req.body.teammates) ? req.body.teammates : [];
  const selectedSlots = Array.isArray(req.body.selectedSlots)
    ? [...new Set(req.body.selectedSlots.map(x => String(x).trim()))]
    : [];

  if (!/^[A-Za-z0-9_-]{1,128}$/.test(tournamentId)) {
    return errorResponse(res, 400, 'Invalid tournament ID');
  }
  if (username.length < 1 || username.length > 60 || !/^\d{6,15}$/.test(gameUid)) {
    return errorResponse(res, 400, 'Invalid player username or Free Fire UID');
  }
  if (teammates.length > 9 || teammates.some(p =>
    !p || typeof p.username !== 'string' || p.username.trim().length < 1 ||
    p.username.trim().length > 60 || !/^\d{6,15}$/.test(String(p.gameUid || ''))
  )) {
    return errorResponse(res, 400, 'Invalid teammate details');
  }
  if (selectedSlots.length > 10 || selectedSlots.some(x => !/^[A-Za-z0-9_-]{1,40}$/.test(x))) {
    return errorResponse(res, 400, 'Invalid selected slots');
  }

  const userRef = db.ref(`users/${uid}`);
  const tournamentRef = db.ref(`tournaments/${tournamentId}`);
  let chargedAmount = 0;
  let walletCharged = false;

  try {
    const tournamentSnap = await tournamentRef.get();
    if (!tournamentSnap.exists()) return errorResponse(res, 404, 'Tournament not found');
    const initialTournament = tournamentSnap.val() || {};
    if (initialTournament.status !== 'upcoming') {
      return errorResponse(res, 409, 'Tournament is not open for joining');
    }

    const slotConfig = initialTournament.slotConfig || {};
    const teamSize = slotConfig.type === 'team'
      ? Math.max(1, Math.min(10, Number(slotConfig.slotsPerEntry) || 1))
      : 1;
    if (teammates.length !== teamSize - 1) {
      return errorResponse(res, 400, 'Team details do not match tournament team size');
    }

    const entryFee = Number(initialTournament.entryFee || 0);
    if (!Number.isFinite(entryFee) || entryFee < 0 || entryFee > 100000) {
      return errorResponse(res, 400, 'Tournament entry fee is invalid');
    }
    chargedAmount = Number((entryFee * teamSize).toFixed(2));

    const slotsEnabled = slotConfig.type && slotConfig.type !== 'disabled';
    if (slotsEnabled) {
      const requiredSlots = Math.max(1, Math.min(10, Number(slotConfig.slotsPerEntry) || 1));
      if (selectedSlots.length !== requiredSlots) {
        return errorResponse(res, 400, `Select exactly ${requiredSlots} slot(s)`);
      }
    } else if (selectedSlots.length) {
      return errorResponse(res, 400, 'Slots are not enabled for this tournament');
    }

    // Debit wallet with Admin SDK; users cannot write their own wallet from the client.
    const walletTx = await userRef.transaction(profile => {
      if (!profile || typeof profile !== 'object') return;
      if (profile.joinedTournaments && profile.joinedTournaments[tournamentId]) return;
      const balance = Number(profile.balance || 0);
      if (!Number.isFinite(balance) || balance < chargedAmount) return;
      profile.balance = Number((balance - chargedAmount).toFixed(2));
      profile.joinedTournaments = profile.joinedTournaments || {};
      profile.joinedTournaments[tournamentId] = true;
      profile.username = username;
      profile.gameUid = gameUid;
      return profile;
    });

    if (!walletTx.committed) {
      const latest = await userRef.get();
      const profile = latest.val() || {};
      if (profile.joinedTournaments && profile.joinedTournaments[tournamentId]) {
        return errorResponse(res, 409, 'You have already joined this tournament');
      }
      const balance = Number(profile.balance || 0);
      if (!Number.isFinite(balance) || balance < chargedAmount) {
        return errorResponse(res, 400, 'INSUFFICIENT_BALANCE');
      }
      return errorResponse(res, 409, 'Wallet update could not be completed');
    }
    walletCharged = true;

    // Atomic tournament registration, capacity check and slot reservation.
    let joinFailure = '';
    const registration = {
      joinedAt: admin.database.ServerValue.TIMESTAMP,
      username,
      gameUid,
      teammates
    };
    if (selectedSlots.length) registration.slots = selectedSlots;

    const tournamentTx = await tournamentRef.transaction(t => {
      joinFailure = '';
      if (!t || t.status !== 'upcoming') { joinFailure = 'Tournament is closed'; return; }
      t.registeredPlayers = t.registeredPlayers || {};
      if (t.registeredPlayers[uid]) { joinFailure = 'You have already joined this tournament'; return; }
      const count = Object.keys(t.registeredPlayers).length;
      const maxPlayers = Number(t.maxPlayers || 0);
      if (maxPlayers > 0 && count >= maxPlayers) { joinFailure = 'Tournament is full'; return; }
      t.slots = t.slots || {};
      for (const slot of selectedSlots) {
        if (t.slots[slot]) { joinFailure = `Slot ${slot} is no longer available`; return; }
      }
      t.registeredPlayers[uid] = registration;
      for (const slot of selectedSlots) t.slots[slot] = uid;
      return t;
    }, undefined, false);

    if (!tournamentTx.committed) {
      // Compensating refund if tournament registration was not committed.
      await userRef.transaction(profile => {
        if (!profile || typeof profile !== 'object') return;
        if (profile.joinedTournaments) delete profile.joinedTournaments[tournamentId];
        profile.balance = Number((Number(profile.balance || 0) + chargedAmount).toFixed(2));
        return profile;
      });
      walletCharged = false;
      return errorResponse(res, 409, joinFailure || 'Tournament registration failed; wallet was refunded');
    }

    // Transaction history is supplementary; registration and debit are already committed.
    try {
      const transactionRef = db.ref(`transactions/${uid}`).push();
      await transactionRef.set({
        type: 'tournament_join',
        amount: -chargedAmount,
        description: `Joined: ${initialTournament.name || 'Tournament'}`,
        timestamp: admin.database.ServerValue.TIMESTAMP,
        details: { tournamentId }
      });
    } catch (historyError) {
      console.error('Tournament join history write failed:', historyError.message);
    }

    return res.json({ success: true, tournamentId, amountDeducted: chargedAmount });
  } catch (error) {
    console.error('Tournament join endpoint error:', error);
    if (walletCharged) {
      try {
        await userRef.transaction(profile => {
          if (!profile || typeof profile !== 'object') return;
          if (profile.joinedTournaments) delete profile.joinedTournaments[tournamentId];
          profile.balance = Number((Number(profile.balance || 0) + chargedAmount).toFixed(2));
          return profile;
        });
      } catch (refundError) {
        console.error('CRITICAL: tournament join refund failed:', refundError);
      }
    }
    return errorResponse(res, 500, 'Unable to join tournament');
  }
});
