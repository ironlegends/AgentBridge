// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! MCP Apps (SEP-1865) : une vue HTML en lecture seule rattachée à un outil
//! publié. L'outil garde son résultat texte ; un hôte compatible affiche en plus
//! la vue dans un iframe isolé, qui ne reçoit que ce résultat.
use serde_json::{json, Value};

/// Identifiant de l'extension, version `2026-01-26` de la spécification.
pub const UI_EXTENSION: &str = "io.modelcontextprotocol/ui";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppView {
    /// Adresse `ui://` de la vue.
    pub uri: String,
    pub name: String,
    pub description: String,
    /// Document HTML autonome : aucune ressource ni connexion externe.
    pub html: String,
    /// Outil dont le résultat alimente la vue.
    pub tool: String,
}

impl AppView {
    /// Ajoute `_meta.ui.resourceUri` à la liste de l'outil de la vue, sans
    /// écraser un `_meta` existant non objet.
    pub(crate) fn annotate(&self, tool: &mut Value) {
        if tool.get("name").and_then(Value::as_str) != Some(self.tool.as_str()) { return; }
        if let Some(meta) = tool.as_object_mut().map(|tool| tool.entry("_meta").or_insert_with(|| json!({}))) {
            if let Some(meta) = meta.as_object_mut() { meta.insert("ui".into(), json!({"resourceUri": self.uri})); }
        }
    }

    pub(crate) fn listing(&self) -> Value {
        json!({"uri": self.uri, "name": self.name, "description": self.description, "mimeType": UI_MIME_TYPE})
    }

    /// Contenu de `resources/read` : CSP vide, donc aucune origine externe permise.
    pub(crate) fn contents(&self) -> Value {
        json!({"contents": [{"uri": self.uri, "mimeType": UI_MIME_TYPE, "text": self.html,
            "_meta": {"ui": {"csp": {"connectDomains": [], "resourceDomains": []}, "prefersBorder": true}}}]})
    }
}
