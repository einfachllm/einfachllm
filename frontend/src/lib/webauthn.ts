// Passkey ceremony plumbing: the server speaks base64url strings, the
// browser's navigator.credentials API speaks ArrayBuffers — convert both ways.

function toBuf(value: string): ArrayBuffer {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  return buf.buffer;
}

function toB64url(buf: ArrayBuffer): string {
  let raw = "";
  for (const byte of new Uint8Array(buf)) raw += String.fromCharCode(byte);
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type ServerOptions = Record<string, unknown> & {
  challenge?: string;
  user?: { id: string; name: string; displayName: string };
  excludeCredentials?: { type: string; id: string }[];
  allowCredentials?: { type: string; id: string }[];
};

export function passkeysSupported(): boolean {
  return typeof navigator !== "undefined" && !!navigator.credentials;
}

export async function createPasskey(options: ServerOptions): Promise<unknown> {
  const publicKey = {
    ...options,
    challenge: toBuf(options.challenge as string),
    user: options.user ? { ...options.user, id: toBuf(options.user.id) } : undefined,
    excludeCredentials: (options.excludeCredentials ?? []).map((c) => ({
      ...c,
      id: toBuf(c.id),
    })),
  } as PublicKeyCredentialCreationOptions;
  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential;
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toB64url(response.clientDataJSON),
      attestationObject: toB64url(response.attestationObject),
    },
  };
}

export async function getPasskey(options: ServerOptions): Promise<unknown> {
  const publicKey = {
    ...options,
    challenge: toBuf(options.challenge as string),
    allowCredentials: (options.allowCredentials ?? []).map((c) => ({
      ...c,
      id: toBuf(c.id),
    })),
  } as PublicKeyCredentialRequestOptions;
  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential;
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toB64url(response.clientDataJSON),
      authenticatorData: toB64url(response.authenticatorData),
      signature: toB64url(response.signature),
    },
  };
}
