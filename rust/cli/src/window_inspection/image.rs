//! Bounds tree content paired with a 360px Cua PNG in the local JSON result.
use super::*;

pub(super) fn bound_screenshot_tree(elements: &mut Vec<Value>) {
    let mut used = 0;
    let count = elements.iter().take_while(|element| {
        // Include both layers of JSON escaping, plus the array separator.
        used += serde_json::to_string(&element.to_string()).expect("serializable text").len() + 1;
        used <= 256 * 1024
    }).count();
    elements.truncate(count);
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    struct CapturedFixture {
        width: usize,
        height: usize,
        capture: Option<NativeSnapshot>,
    }

    impl Backend for CapturedFixture {
        fn inspect(&mut self) -> io::Result<NativeWindow> {
            Ok(NativeWindow { identity: "selected".into(), x: -32768, y: -32768,
                width: self.width as u64, height: self.height as u64, enabled: true })
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities { backend: "x11_scoped_events", tree: "x11_window_tree_not_accessibility",
                actions: &["wait", "click", "send_keys"], screenshot: true }
        }
        fn snapshot(&mut self, _: SnapshotOptions) -> io::Result<NativeSnapshot> {
            Ok(self.capture.take().unwrap())
        }
        #[cfg(any(target_os="linux",target_os="macos"))]
        fn confirm(&mut self, _: &DedicatedWindow) -> io::Result<()> { unreachable!() }
        fn action(&mut self, _: &Action, _allowed:&dyn Fn()->bool) -> io::Result<Value> { unreachable!() }
    }

    #[test]
    fn selected_window_image_and_tree_fit_the_json_rpc_response() {
        use agent_bridge_gateway::{JsonRpcId, JsonRpcResponse};

        for (width, height) in [(800, 600), (2048, 1536), (1024, 720)] {
            let mut elements: Vec<_> = (0..200).map(|i| json!({
                "ref":format!("control:{}", i + 1), "role":"x11_window",
                "name":if width > 800 { "\\\"".repeat(512) } else { format!("Document section {i}") },
                "class_name":"Editor",
                "x":0,"y":0,"width":width,"height":height,"supports_click":true,
                "supports_send_keys":true,"synthetic_events_may_be_ignored":true
            })).collect();
            bound_screenshot_tree(&mut elements);
            if width == 800 { assert_eq!(elements.len(), 200); }
            else { assert!(!elements.is_empty() && elements.len() < 200); }
            // Worst-case RGBA payload before PNG compression, plus wire framing.
            let image=json!({"mime_type":"image/png","data_base64":"A".repeat(720_000),
                "width":360,"height":360,"scope":"selected_window","source":"cua_x11_composite_exact"});
            let window_id = "00000000-0000-4000-8000-000000000001";
            let mut selection = DedicatedWindow { foreground:false,desktop_name: "fixture".into(),
                title: "Editor".into(), class_name: "Editor".into(), executable: std::env::current_exe().unwrap() };
            if width == 1024 {
                // Exercise the validated byte ceilings and maximum JSON escaping.
                selection.title = "\\\"".repeat(128);
                selection.class_name = selection.title.clone();
                let cwd = std::env::current_dir().unwrap();
                let root = cwd.ancestors().last().unwrap();
                selection.executable = root.join("\u{1}".repeat(4096 - root.to_str().unwrap().len()));
                assert_eq!(selection.executable.to_str().unwrap().len(), 4096);
            }
            selection.validate().unwrap();
            let capture = NativeSnapshot { truncated: elements.len() < 200, elements, screenshot: Some(image),
                screenshot_status: "captured_cua_selected_window" };
            let mut session = Session { selection, approved_identity: "selected".into(), ticket: None,
                observation: None, workstation:None, backend: Box::new(CapturedFixture { width, height, capture: Some(capture) }) };
            let snapshot = session.render(window_id, SnapshotOptions {
                tree: true, screenshot: true,
                #[cfg(target_os="macos")]
                interactive: true,
                maximum: 200,
            }).unwrap();
            let result = serde_json::to_value(tool_result(Ok(snapshot))).unwrap();
            let reply = JsonRpcResponse::success(JsonRpcId::String(window_id.into()), result);
            let bytes = serde_json::to_string(&reply).unwrap().len();
            println!("{width}x{height} serialized response: {bytes} bytes");
            assert!(bytes <= 1024 * 1024, "{width}x{height} response was {bytes} bytes");
        }
    }
}
