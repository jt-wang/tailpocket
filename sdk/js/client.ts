// One TypeScript API over the native bridge (TailPocketBridge on iOS and Android), for any
// JavaScript that runs inside a native app: NSH apps (`host`), React Native (the native module).
// The native side does the work; this file only names the calls and shapes the answers.

/** A route type: Tailcat, the local network, or a tailpocket-relay. */
export type TailPocketRouteType = "tailcat" | "lan" | "relay";

/** How JavaScript reaches the native bridge. `timeoutMs` 0 waits as long as the native side takes. */
export interface TailPocketTransport {
  call(name: string, args?: unknown, timeoutMs?: number): Promise<unknown>;
  on(event: string, listener: (data: unknown) => void): (() => void) | { remove(): void } | void;
}

export interface TailPocketInvite { v: number; address: string; port: number; key: string; proof: string; expiresAt: number; name?: string }
/** One way to reach a computer (v0.3). `m: "opaque"`: the relay carries the app's own encryption. */
export interface TailPocketRoute { t: "tailcat" | "relay" | "lan" | string; a?: string[]; p?: number; u?: string; r?: string; m?: "opaque"; inv?: TailPocketInvite }
/** A v2 invite (`tailpocket2:`): every route and the computer's end-to-end key. */
export interface TailPocketInvite2 { v: 2; name?: string; exp: number; pk?: string; psk?: string; via: TailPocketRoute[] }
/** Store like a password: it holds the phone's private key. `pk` and `via` (v0.3) arrive with `sync()` for links paired before v0.3;
 *  a link paired over a relay may have no `address`. */
export interface TailPocketHostLink { address?: string; port?: number; name: string; payload?: string | null; key: string; pk?: string; via?: TailPocketRoute[] }
/**
 * `direct` or `relay` over Tailcat, `relay` over your tailpocket-relay (`relay` is its host name), or `lan`.
 * Since v0.3.1 `kind` tells them apart: `lan`, `direct` (Tailcat peer to peer), `derp` (Tailcat through a DERP relay:
 * `derpRegion`, and `derpCode` and `derpHost` when known) or `relay` (tailpocket-relay: `relayHost`).
 */
export interface TailPocketPath {
  route: "direct" | "relay" | "lan" | string; relay: string;
  kind?: "lan" | "direct" | "derp" | "relay" | string; derpRegion?: number; derpCode?: string; derpHost?: string; relayHost?: string;
}
/**
 * Why the last connection attempt failed (v0.3.4). `reason` is what to tell the user:
 * - `refused` or `handshake-closed`: something answered for the computer and did not take this phone (your relay has no
 *   computer in its room, the computer's address refused it, or it closed the encrypted handshake). TailPocket is not
 *   running there, or the computer was reset: open it, or pair again.
 * - `no-answer`: no route answered. The computer is off or asleep, or this network blocks it (a plane's Wi-Fi).
 * - `relay-down`: your relay answered but would not carry the phone, and nothing else answered.
 * - `""`: `code` says it (`revoked`, `unauthorized`, `mismatch`), or no route was tried.
 *
 * `routes` is every route tried (`r`: `refused`, `no-host`, `handshake-closed`, `relay-down`, `no-answer`); `at` is
 * milliseconds since 1970. Not authenticated (only `revoked` comes from the computer itself): anyone on the network can
 * refuse a connection or pose as the relay. Use it for the message the user sees; never delete the link because of it.
 */
export interface TailPocketDialFailure {
  code: string;
  reason: "refused" | "handshake-closed" | "no-answer" | "relay-down" | "" | string;
  route: string;
  routes: { t: string; r: string }[];
  at: number;
}
export interface TailPocketConnection {
  /** `http://127.0.0.1:<port>/_tailpocket/<token>`: requests under it reach the computer's forwarded port, without the prefix.
   *  Build every URL by appending to it (`${baseUrl}/api/info`); a URL resolved against "/" (`new URL("/api/info", baseUrl)`)
   *  drops the prefix and gets 403, since any program on the phone can reach the loopback port. */
  baseUrl: string;
  port: number;
  /** The secret every connection to the forward presents: in `baseUrl`'s path, or the header `Tailpocket-Token`. A client of
   *  another protocol (its own TLS) starts the connection with the line `TP-FWD <token>\n`. Keep it in memory only. */
  token: string;
  /** Registers this phone's end-to-end key over Tailcat (links from before v0.3) and returns the updated link; a link from the store is saved. */
  sync(timeoutMs?: number): Promise<TailPocketHostLink>;
  /** How the connection reaches the computer now; rejects with `revoked` once the computer removed this phone. */
  path(timeoutMs?: number): Promise<TailPocketPath>;
  /** The link with the computer's latest routes. */
  link(): Promise<TailPocketHostLink>;
  /** Makes a push key for this computer (kept natively, never in JavaScript), and gives it with the push handle from
   *  `push.register` over the authenticated session. Resolves to the key id: keep it with the computer's slot.
   *  `push-refused` (the computer's `reason`), `push-unsupported`. */
  givePush(options: { gateway: string; app: string; pushHandle: string; timeoutMs?: number }): Promise<{ kid: string }>;
  /** Tells the computer to forget this phone's push target, and deletes the key `kid` if given. */
  clearPush(kid?: string, timeoutMs?: number): Promise<void>;
  /** Why the last connection attempt failed, or `null` when none failed since the last one that worked (v0.3.4). The
   *  forward only closes a connection whose attempt failed, so `fetch` sees a network error; read this then. */
  lastFailure(): Promise<TailPocketDialFailure | null>;
  close(): Promise<void>;
}
/** A push handle from the gateway (docs/PUSH.md); register again before `expires` (unix seconds). */
export interface TailPocketPushRegistration { handle: string; expires: number }
export interface TailPocketNearbyHost { name: string }
export interface TailPocketPendingPairing {
  /** Show this; the computer's owner checks it matches before approving. */
  code: string;
  /** Waits for the approval; pass the invite it returns to `pair`. */
  finish(timeoutMs?: number): Promise<TailPocketInvite>;
  cancel(): Promise<void>;
}

/** Codes: invalid-invite, expired, unauthorized (after the emoji: refused on the computer, or a spent code), unreachable, revoked (delete the link), mismatch, handshake-closed, denied, not-paired,
 *  unsupported, cancelled, unknown-handle, … Only `revoked` means the computer removed this phone. */
export class TailPocketError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = "TailPocketError";
    this.code = code;
  }
}

const PAIR_TIMEOUT_MS = 90_000;
// A v2 pairing also waits for the computer's user to compare the emoji (the native side adds a minute).
const CONFIRM_MS = 60_000;
const LOCAL_TIMEOUT_MS = 300_000;
// The native side times out first; the transport only needs to outlast it.
const SLACK_MS = 15_000;

export function createTailPocket(transport: TailPocketTransport) {
  const call = async <T>(name: string, args?: unknown, timeoutMs?: number): Promise<T> => {
    try {
      return (await transport.call(name, args, timeoutMs)) as T;
    } catch (e: any) {
      const code = typeof e?.code === "string" && e.code ? e.code : String(e?.message ?? e);
      throw new TailPocketError(code, e?.message);
    }
  };
  const unsubscribe = (s: ReturnType<TailPocketTransport["on"]>) => {
    if (typeof s === "function") s();
    else if (s && typeof s.remove === "function") s.remove();
  };

  return {
    newKey: () => call<string>("tailPocket.newKey"),
    publicKey: (key: string) => call<string | null>("tailPocket.publicKey", { key }),
    inviteText: (text: string, prefix?: string) => call<string | null>("tailPocket.inviteText", prefix ? { text, prefix } : { text }),
    decodeInvite: (text: string, prefix?: string) => call<TailPocketInvite>("tailPocket.decodeInvite", prefix ? { text, prefix } : { text }),
    /** A v2 invite, or a v1 one as a single tailcat route. */
    decodeInvite2: (text: string, prefix?: string) => call<TailPocketInvite2>("tailPocket.decodeInvite2", prefix ? { text, prefix } : { text }),

    /** Shows the camera until a QR code with an invite is seen. */
    /** The camera, until a QR with an invite: v1 or v2 with the default prefixes, else `prefix` (and `prefix2`, the app's v2 prefix). */
    /** `nearby: true` (Android): the camera-denied page also offers Pair nearby, which rejects with "pair-nearby". */
    scan: (prefix?: string, prefix2?: string, options?: { nearby?: boolean }) =>
      call<string>("tailPocket.scan", { ...(prefix ? { prefix } : {}), ...(prefix2 ? { prefix2 } : {}), ...(options?.nearby ? { nearby: true } : {}) }, 0),

    /** Pairs with the computer that made `invite` (the QR text, or a decoded invite) over whichever of its routes works.
     *  A v2 invite (v0.3 computers) calls `onEmoji` with four emoji once the computer waits for its user to compare them:
     *  show them with "Check that your computer shows the same, then confirm there"; the promise then resolves with the
     *  link once the computer's user confirms. `unauthorized` after the emoji: the user said no or the code was spent,
     *  so ask for a new code on the computer. A phone pairing again after a lost reply gets the link with no emoji. */
    pair: async (invite: string | TailPocketInvite | TailPocketInvite2,
                 options: { device: string; save?: boolean; slot?: string; phoneKey?: string; timeoutMs?: number; derpMapUrl?: string; onEmoji?: (emoji: string[]) => void }) => {
      const { onEmoji, ...rest } = options;
      const sub = onEmoji ? transport.on("tailPocket.pair.emoji", (data) => onEmoji(((data as { emoji?: string[] })?.emoji) ?? [])) : undefined;
      try {
        return await call<TailPocketHostLink>("tailPocket.pair", { invite, ...rest }, (options.timeoutMs ?? PAIR_TIMEOUT_MS) + CONFIRM_MS + SLACK_MS);
      } finally {
        unsubscribe(sub);
      }
    },

    /** Reach computers over Tailcat only: pair, connect and sync then never use the relay or local network routes a
     *  computer lists. Set it before `connect`; open connections keep the setting they started with. */
    setTailcatOnly: (on: boolean) => call<void>("tailPocket.setTailcatOnly", { on }),

    /** The route types the phone may use (v0.3.2): any of "tailcat", "lan", "relay". Without "tailcat", pair and
     *  connect never start a Tailcat client, so the phone talks to no Tailcat or DERP server. `null` allows every
     *  route. Rejects with `invalid-routes` for an empty, unknown or repeated route. It turns setTailcatOnly off, and setTailcatOnly(true) clears it: the last call decides. */
    setRoutes: (routes: TailPocketRouteType[] | null) =>
      // Only null allows every route: undefined (a setting that did not load) would be dropped on the way to the
      // native side and must not widen the phone's routes.
      routes === null || Array.isArray(routes)
        ? call<void>("tailPocket.setRoutes", { routes })
        : Promise.reject(new TailPocketError("invalid-routes")),

    /** Opens the tunnel to a saved (or given) computer. */
    connect: async (options: { link?: TailPocketHostLink; slot?: string; derpMapUrl?: string } = {}): Promise<TailPocketConnection> => {
      const c = await call<{ handle: number; port: number; baseUrl: string; token: string }>("tailPocket.connect", options);
      const handle = c.handle;
      return {
        baseUrl: c.baseUrl, port: c.port, token: c.token,
        sync: (timeoutMs?: number) => call<TailPocketHostLink>("tailPocket.sync", timeoutMs ? { handle, timeoutMs } : { handle }, (timeoutMs ?? 30_000) + SLACK_MS),
        path: (timeoutMs?: number) => call<TailPocketPath>("tailPocket.path", timeoutMs ? { handle, timeoutMs } : { handle }, (timeoutMs ?? 5_000) + SLACK_MS),
        link: () => call<TailPocketHostLink>("tailPocket.link", { handle }),
        givePush: (o: { gateway: string; app: string; pushHandle: string; timeoutMs?: number }) =>
          call<{ kid: string }>("tailPocket.push.give", { handle, ...o }, (o.timeoutMs ?? 30_000) + SLACK_MS),
        clearPush: (kid?: string, timeoutMs?: number) =>
          call<void>("tailPocket.push.clear", { handle, ...(kid ? { kid } : {}), ...(timeoutMs ? { timeoutMs } : {}) }, (timeoutMs ?? 30_000) + SLACK_MS),
        lastFailure: async () => (await call<TailPocketDialFailure | null>("tailPocket.lastFailure", { handle })) ?? null,
        close: () => call<void>("tailPocket.disconnect", { handle }),
      };
    },

    /** Lists computers advertising `service` on this Wi-Fi; resolves to a stop function. */
    nearby: async (service: string, onHosts: (hosts: TailPocketNearbyHost[]) => void): Promise<() => Promise<void>> => {
      const sub = transport.on("tailPocket.nearby", (data) => onHosts(((data as { hosts?: TailPocketNearbyHost[] })?.hosts) ?? []));
      try {
        await call<void>("tailPocket.nearby.start", { service });
      } catch (e) {
        unsubscribe(sub);
        throw e;
      }
      return async () => {
        unsubscribe(sub);
        await call<void>("tailPocket.nearby.stop");
      };
    },

    /** Starts pairing with a nearby computer (by name from `nearby`, or by address): show `code`,
     *  then `pair(await finish(), …)`. */
    pairNearby: async (options: { name?: string; address?: string; device?: string; label?: string }): Promise<TailPocketPendingPairing> => {
      const { op, code } = await call<{ op: number; code: string }>("tailPocket.local.begin", options);
      return {
        code,
        finish: (timeoutMs?: number) =>
          call<TailPocketInvite>("tailPocket.local.finish", timeoutMs ? { op, timeoutMs } : { op }, (timeoutMs ?? LOCAL_TIMEOUT_MS) + SLACK_MS),
        cancel: () => call<void>("tailPocket.local.cancel", { op }),
      };
    },

    /** Push (docs/PUSH.md §1). The device token comes from the app (APNs as hex, or FCM); the native side keeps the
     *  generation and push keys, and attests when the bridge was made with an attester. Errors: stale-generation,
     *  attestation-required, attestation-failed, attest-key-unknown, rate-limited, unreachable, timeout, unsupported. */
    push: {
      /** Registers the device token with the gateway; give the handle to each computer with `connection.givePush`. */
      register: (o: { gateway: string; app: string; token: string; platform?: "apns" | "fcm"; timeoutMs?: number }) =>
        call<TailPocketPushRegistration>("tailPocket.push.register", o, 2 * (o.timeoutMs ?? 30_000) + SLACK_MS),
      /** After removing a computer: makes every handle given so far stop working, deletes `kid`'s key, and registers at the
       *  next generation. Give the new handle to the computers that stay. */
      revoke: (o: { gateway: string; app: string; token: string; kid?: string; platform?: "apns" | "fcm"; timeoutMs?: number }) =>
        call<TailPocketPushRegistration>("tailPocket.push.revoke", o, 4 * (o.timeoutMs ?? 30_000) + SLACK_MS),
      /** Deletes a computer's push key, for a computer that is gone. */
      forget: (kid: string) => call<void>("tailPocket.push.forget", { kid }),
    },

    /** The native store (Keychain / Android Keystore): the phone key and saved computers by slot. */
    store: {
      phoneKey: () => call<string>("tailPocket.store.phoneKey"),
      saveLink: (link: TailPocketHostLink, slot?: string) => call<void>("tailPocket.store.saveLink", slot ? { link, slot } : { link }),
      link: (slot?: string) => call<TailPocketHostLink | null>("tailPocket.store.link", slot ? { slot } : {}),
      deleteLink: (slot?: string) => call<void>("tailPocket.store.deleteLink", slot ? { slot } : {}),
    },
  };
}

export type TailPocketClient = ReturnType<typeof createTailPocket>;
