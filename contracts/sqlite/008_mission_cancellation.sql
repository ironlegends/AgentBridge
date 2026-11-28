CREATE TABLE missions_v8(
  mission_id TEXT PRIMARY KEY,
  project_id TEXT REFERENCES projects(project_id),
  goal TEXT NOT NULL CHECK(length(goal)>0),
  status TEXT NOT NULL CHECK(status IN ('active','blocked','completed','cancelled')),
  current_revision INTEGER NOT NULL CHECK(current_revision>=1),
  orchestrator_enabled INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0,
  actor_context_handle TEXT NOT NULL,
  create_idempotency_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
INSERT INTO missions_v8(mission_id,project_id,goal,status,current_revision,
  orchestrator_enabled,priority,actor_context_handle,create_idempotency_key,created_at,updated_at)
SELECT mission_id,project_id,goal,status,current_revision,orchestrator_enabled,
  priority,actor_context_handle,create_idempotency_key,created_at,updated_at
FROM missions;
DROP TABLE missions;
ALTER TABLE missions_v8 RENAME TO missions;
