// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! MCP Apps (SEP-1865) attaches a read-only HTML view to a published tool.
//! The tool keeps its text result. A compatible host also displays the view
//! in a sandboxed iframe that receives only that result.
use serde_json::{json, Value};

/// Extension identifier from the `2026-01-26` specification.
pub const UI_EXTENSION: &str = "io.modelcontextprotocol/ui";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// Static, bundled resource. Cloning a gateway never copies its HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppView {
    /// The view's `ui://` address.
    pub uri: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Self-contained HTML document with no external resources or connections.
    pub html: &'static str,
    /// Tool whose result supplies the view.
    pub tool: &'static str,
}

impl AppView {
    /// Add `_meta.ui.resourceUri` to the tool listing. Preserve an existing
    /// `_meta` value if it is not an object.
    pub(crate) fn annotate(&self, tools: &mut Value) {
        let Some(tool) = tools.as_array_mut().and_then(|items| items.iter_mut()
            .find(|item| item["name"] == self.tool)) else { return };
        if tool.get("_meta").is_none() || tool["_meta"].is_object() {
            tool["_meta"]["ui"] = json!({"resourceUri": self.uri});
        }
    }

    pub(crate) fn supported_by(&self, capabilities: &Value) -> bool {
        capabilities["extensions"][UI_EXTENSION]["mimeTypes"].as_array()
            .is_some_and(|types| types.iter().any(|mime| mime == UI_MIME_TYPE))
    }

    pub(crate) fn listing(&self) -> Value {
        json!({"uri": self.uri, "name": self.name, "description": self.description, "mimeType": UI_MIME_TYPE})
    }

    /// The `resources/read` response uses empty CSP allowlists to block external origins.
    pub(crate) fn contents(&self) -> Value {
        json!({"contents": [{"uri": self.uri, "mimeType": UI_MIME_TYPE, "text": self.html,
            "_meta": {"ui": {"csp": {"connectDomains": [], "resourceDomains": []}, "prefersBorder": true}}}]})
    }
}
