import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelaySandboxIdentity,
} from "@open-e2ee/signal-protocol-sdk";
import { inMemoryStore } from "@open-e2ee/signal-protocol-sdk/local/store/memory";

const relayUrl =
  process.env.VITE_OPEN_E2EE_SIGNAL_RELAY_URL ??
  process.env.OPEN_E2EE_SIGNAL_RELAY_URL;

if (!relayUrl) {
  throw new Error(
    "Missing VITE_OPEN_E2EE_SIGNAL_RELAY_URL. Create a Sandbox project with the OpenE2EE CLI first."
  );
}

const aliceStorage = inMemoryStore();
const bobStorage = inMemoryStore();

const alice = await createHostedSignalProtocolClient({
  adapters: { storage: aliceStorage },
  hosted: {
    relayUrl,
    getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(aliceStorage),
  },
});

const bob = await createHostedSignalProtocolClient({
  adapters: { storage: bobStorage },
  hosted: {
    relayUrl,
    getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(bobStorage),
  },
});

const expected = "V.ZON encrypted delivery test";
let timeout;

try {
  const received = new Promise((resolve, reject) => {
    bob.registerHook("onMessageDecrypted", async (message) => {
      if (message.content !== expected) {
        reject(new Error("The recipient decrypted unexpected message content."));
        return;
      }
      resolve(message);
    });
  });

  bob.startRelaySubscription();
  await alice.send(bob.userId, expected);

  const message = await Promise.race([
    received,
    new Promise((_, reject) => {
      timeout = setTimeout(
        () => reject(new Error("No decrypted message arrived within 30 seconds.")),
        30_000
      );
    }),
  ]);

  console.log("PASS: sender encrypted a message and recipient decrypted it.");
  console.log("Sender account:", alice.userId);
  console.log("Recipient account:", bob.userId);
  console.log("Decrypted content:", message.content);
  console.log("The relay handled encrypted envelopes, not the plaintext.");
} finally {
  clearTimeout(timeout);
  await Promise.all([bob.stop(), alice.stop()]);
}
