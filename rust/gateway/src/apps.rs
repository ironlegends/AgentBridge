// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! MCP Apps (SEP-1865) : une vue HTML en lecture seule rattachée à un outil
//! publié. L'outil garde son résultat texte ; un hôte compatible affiche en plus
//! la vue dans un iframe isolé, qui ne reçoit que ce résultat.
use serde_json::{json, Value};

/// Identifiant de l'extension, version `2026-01-26` de la spécification.
pub const UI_EXTENSION: &str = "io.modelcontextprotocol/ui";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// Static, bundled resource. Cloning a gateway never copies its HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppView {
    /// Adresse `ui://` de la vue.
    pub uri: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Document HTML autonome : aucune ressource ni connexion externe.
    pub html: &'static str,
    /// Outil dont le résultat alimente la vue.
    pub tool: &'static str,
}

impl AppView {
    /// Ajoute `_meta.ui.resourceUri` à la liste de l'outil de la vue, sans
    /// écraser un `_meta` existant non objet.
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

    /// Contenu de `resources/read` : CSP vide, donc aucune origine externe permise.
    pub(crate) fn contents(&self) -> Value {
        json!({"contents": [{"uri": self.uri, "mimeType": UI_MIME_TYPE, "text": self.html,
            "_meta": {"ui": {"csp": {"connectDomains": [], "resourceDomains": []}, "prefersBorder": true}}}]})
    }
}
