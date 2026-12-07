// A passkey's PRF output, the key a device in a browser is sealed under
// (spec D-91). Kontor never sees the passkey: the browser and the
// authenticator derive 32 bytes from it and a salt, the same bytes each
// time for the same passkey, site and salt, and `Device.load` seals the
// device's keys under them.
//
//   const passkey = await enroll({ name: "alice@example.com" });
//   localStorage.setItem("kontor-passkey", passkey.id);   // not secret
//   ...
//   const prf = await unlock(localStorage.getItem("kontor-passkey"));
//   const device = await Device.load("alice", prf);
//
// If the authenticator has no PRF extension, `enroll` says so: load the
// device without a passkey, and its keys last for the session only
// (D-92).

/** The salt the PRF is evaluated at. Changing it changes the key. */
const SALT = new TextEncoder().encode("kontor-web device keys v1");

const base64url = {
  encode(bytes) {
    let s = "";
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  },
  decode(text) {
    const s = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  },
};

function random(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

/**
 * Makes a passkey for this site that offers the PRF extension.
 *
 * @param {{ name: string, displayName?: string, rp?: string }} who
 * @returns {Promise<{ id: string, prf: Uint8Array | null }>} the passkey's
 *   credential ID (base64url, to keep: it is not secret), and the PRF
 *   output if the authenticator gave it at once (some give it only when
 *   the passkey is used: then call `unlock`).
 * @throws if the authenticator does not offer the PRF extension.
 */
export async function enroll(who) {
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { name: who.rp ?? location.hostname },
      user: { id: random(16), name: who.name, displayName: who.displayName ?? who.name },
      challenge: random(32),
      pubKeyCredParams: [
        { type: "public-key", alg: -8 }, // Ed25519
        { type: "public-key", alg: -7 }, // ES256
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: { eval: { first: SALT } } },
    },
  });
  const prf = credential.getClientExtensionResults().prf;
  if (!prf?.enabled) {
    throw new Error("this authenticator does not offer the PRF extension");
  }
  const first = prf.results?.first;
  return { id: base64url.encode(credential.rawId), prf: first ? new Uint8Array(first) : null };
}

/**
 * Uses the passkey whose credential ID is `id` (from `enroll`), or any of
 * this site's passkeys if `id` is not given, and returns its PRF output:
 * the 32 bytes to give `Device.load`.
 *
 * @param {string} [id]
 * @returns {Promise<Uint8Array>}
 * @throws if the person declines, or the passkey gives no PRF output.
 */
export async function unlock(id) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      allowCredentials: id ? [{ type: "public-key", id: base64url.decode(id) }] : [],
      userVerification: "required",
      extensions: { prf: { eval: { first: SALT } } },
    },
  });
  const first = assertion.getClientExtensionResults().prf?.results?.first;
  if (!first || first.byteLength !== 32) {
    throw new Error("the passkey gave no PRF output");
  }
  return new Uint8Array(first);
}
