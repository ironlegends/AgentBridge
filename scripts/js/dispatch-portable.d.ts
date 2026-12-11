declare namespace PortableDispatch {
  type Fields = Record<string, unknown>;
  type Actor = { context_id: string; context_handle: string };
  type Mission = { actor: Actor; mission_id: string };
  type Assignment = Mission & { subtask_id: string; assignee_context_id: string };
  type Envelope = { isError?: boolean; structuredContent?: unknown; content?: readonly { type?: string; text?: string }[] };
  type CallTool = (request: { name: string; arguments: Fields }) => Envelope | PromiseLike<Envelope>;
  type Task = Fields & { revision: number };
  type Reconcile = { kind: "reconcile"; subtask: Task | null; subtask_id?: unknown; receipt?: Fields };
  type Changed<K extends string> = { kind: K; receipt: Fields & { replayed: false; subtask: Task } };
  type Decision<K extends string> = Changed<K> | Reconcile | { kind: "idle" };
}
