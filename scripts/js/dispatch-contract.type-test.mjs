import { workerPickup } from "../../skills/agent-bridge-web-dispatch/portable.mjs";

/** @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Mission} mission
 * @param {Awaited<ReturnType<WebDispatch.Dispatch>>["failureClass"]} failure */
async function checkDispatchContracts(callTool, mission, failure) {
  const pickup = await workerPickup(callTool, mission);
  if (pickup.kind === "execute") {
    pickup.receipt.subtask.revision.toFixed();
    // @ts-expect-error A verified revision is a number.
    pickup.receipt.subtask.revision.toUpperCase();
    // @ts-expect-error The gateway's summary remains unknown until inspected.
    pickup.receipt.subtask.summary.trim();
  } else if (pickup.kind === "reconcile") {
    // @ts-expect-error Reconciliation does not guarantee a fresh receipt.
    pickup.receipt.subtask.revision;
  }
  failure = "consent";
  // @ts-expect-error A provider status code is not a dispatch failure class.
  failure = "HTTP 429";
}
