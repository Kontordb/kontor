/** Makes a passkey for this site that offers the PRF extension. */
export function enroll(who: {
  name: string;
  displayName?: string;
  rp?: string;
}): Promise<{ id: string; prf: Uint8Array | null }>;

/** The PRF output of the passkey whose credential ID is `id`: the 32 bytes for `Device.load`. */
export function unlock(id?: string): Promise<Uint8Array>;
