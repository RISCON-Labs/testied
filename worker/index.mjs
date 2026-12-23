import { handleLocalizedRequest } from "./i18n.mjs";
import { handleIntakeApiRequest } from "./api-intake.mjs";
import { handleWitnessApiRequest } from "./api-witness.mjs";
import { runScheduledClosedLoopTick, processVerifiedInboundEmail } from "./closed-loop.mjs";

export default {
  async fetch(request, env) {
    const witnessResponse = await handleWitnessApiRequest(request, env);
    if (witnessResponse) return witnessResponse;

    const apiResponse = await handleIntakeApiRequest(request, env);
    if (apiResponse) return apiResponse;

    const localized = await handleLocalizedRequest(request, env);
    if (localized) return localized;

    return env.ASSETS.fetch(request);
  },

  async scheduled(_controller, env, ctx) {
    if (!env?.TESTIED_DB) return;
    const work = runScheduledClosedLoopTick(env.TESTIED_DB, env);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(work);
    } else {
      await work;
    }
  },

  async email(message, env) {
    if (!env?.TESTIED_DB) {
      if (typeof message?.setReject === "function") {
        message.setReject("Testied intake database unavailable");
      }
      return;
    }
    const nowIso = typeof env?.__NOW_ISO === "string" ? env.__NOW_ISO : new Date().toISOString();
    try {
      const res = await processVerifiedInboundEmail({
        db: env.TESTIED_DB,
        env,
        rawEmail: message.raw,
        envelopeTo: typeof message?.to === "string" ? message.to : "",
        nowIso,
      });
      if (!res.ok && typeof message?.setReject === "function") {
        message.setReject(`Verification rejected: ${res.code}`);
      }
    } catch {
      if (typeof message?.setReject === "function") {
        message.setReject("Verification rejected: INTERNAL_PROCESSING_ERROR");
      }
    }
  },
};
