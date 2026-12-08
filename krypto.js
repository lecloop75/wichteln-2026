// Ver- und Entschlüsselung der Lose; wird von der Webseite und von auslosen.mjs genutzt.
globalThis.Wichteln = (() => {
  const enc = new TextEncoder();
  const zuB64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
  const vonB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

  async function schluessel(salz, user, passwort) {
    const name = user.trim().toLowerCase();
    const pw = passwort.trim().toLowerCase();
    const basis = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: enc.encode(salz + '|' + name) },
      basis, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function verschluesseln(key, daten) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    // Auf gleiche Länge auffüllen, damit die Länge keinen Namen verrät.
    const text = enc.encode(JSON.stringify(daten).padEnd(400));
    return { iv: zuB64(iv), ct: zuB64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, text)) };
  }

  // Probiert alle Lose; nur das eigene lässt sich entschlüsseln. Sonst null.
  async function anmelden(lose, user, passwort) {
    const key = await schluessel(lose.salz, user, passwort);
    for (const l of lose.eintraege) {
      try {
        const klar = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: vonB64(l.iv) }, key, vonB64(l.ct));
        return JSON.parse(new TextDecoder().decode(klar));
      } catch { /* nicht das eigene Los */ }
    }
    return null;
  }
  return { schluessel, verschluesseln, anmelden };
})();
