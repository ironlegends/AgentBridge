use super::*;
use std::io::{BufRead, Write};
use std::process::{Child, Command, Stdio};

#[test]
fn display_and_process_identity_reject_aliases_and_parse_hostile_comm() {
    assert!(!has_wayland_session(|_| None));
    for (name, value, expected) in [("WAYLAND_SOCKET", "3", true), ("WAYLAND_SOCKET", "", true),
        ("WAYLAND_DISPLAY", "wayland-0", true), ("WAYLAND_DISPLAY", "", false),
        ("XDG_SESSION_TYPE", "Wayland", true), ("XDG_SESSION_TYPE", "x11", false)] {
        assert_eq!(has_wayland_session(|key| (key == name).then(|| value.into())), expected, "{name}");
    }
    if std::env::var_os("WAYLAND_SOCKET").is_some() {
        assert!(session_display(&selected("0")).unwrap_err().to_string().starts_with("WINDOW_WAYLAND_UNSUPPORTED"));
    }
    assert_eq!(display("x11:12.1").unwrap(), Display { number:12,screen:1 });
    for value in ["x11:localhost:0","x11:tcp/host:0","x11:../0","x11:00","x11:0.00","x11:0.0.0","x11:-1","x11:65536"] {
        assert!(display(value).is_err(),"{value}");
    }
    let stat = format!("123 (space ) and (paren) S {} 4242 99",std::iter::repeat_n("0",18).collect::<Vec<_>>().join(" "));
    assert_eq!(start_time(&stat).unwrap(),4242);
    let selection = selected("0");
    let process = process_identity(std::process::id(),&selection).unwrap();
    assert_eq!(process.pid,std::process::id());
    assert!(process.started>0);
    let mut wrong = selection; wrong.executable=PathBuf::from("/not-the-selected-executable");
    assert_eq!(process_identity(std::process::id(),&wrong).unwrap_err().to_string(),"WINDOW_EXECUTABLE_MISMATCH");
}

#[test]
fn stalled_x11_handshake_is_bounded_and_connection_stays_revoked() {
    let (socket,_peer)=UnixStream::pair().unwrap();
    let (inner,_)=DefaultStream::from_unix_stream(socket).unwrap();
    let stream=BoundedStream {inner,deadline:Mutex::new(Instant::now()+Duration::from_millis(35)),dead:Default::default()};
    let start=Instant::now();
    let result=RustConnection::connect_to_stream(stream,0);
    assert!(result.is_err());
    assert!(start.elapsed()<Duration::from_secs(1));
    let (socket,_peer)=UnixStream::pair().unwrap();
    let (inner,_)=DefaultStream::from_unix_stream(socket).unwrap();
    let stream=BoundedStream {inner,deadline:Mutex::new(Instant::now()),dead:Default::default()};
    assert!(stream.remaining().is_err());
    assert!(stream.budget(Duration::from_secs(2)).is_err());
}

struct Server { child: Child, number:String, errors:Option<std::thread::JoinHandle<Vec<u8>>> }
impl Drop for Server {fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();if let Some(errors)=self.errors.take(){let _=errors.join();}}}
impl Server {
    fn start()->Self {
        let child=Command::new("Xvfb").args(["-displayfd","1","-screen","0","1024x768x24","-nolisten","tcp","-ac","-noreset"])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .expect("The native X11 regression requires Xvfb (its own isolated display; never the user's DISPLAY)");
        let mut server=Self{child,number:String::new(),errors:None};
        let mut errors=server.child.stderr.take().unwrap();
        server.errors=Some(std::thread::spawn(move||{
            let mut collected=Vec::new();let mut buffer=[0u8;1024];
            loop {match errors.read(&mut buffer){Ok(0)|Err(_)=>break,Ok(count)=>{
                let keep=count.min(4096usize.saturating_sub(collected.len()));collected.extend_from_slice(&buffer[..keep]);
            }}}
            collected
        }));
        let output=server.child.stdout.take().unwrap();
        let (send,receive)=std::sync::mpsc::channel();
        let reader=std::thread::spawn(move||{let mut line=String::new();let result=std::io::BufReader::new(output).read_line(&mut line);let _=send.send((result,line));});
        let received=receive.recv_timeout(Duration::from_secs(5));
        if let Ok((Ok(_),line))=received{server.number=line.trim().into();}
        if server.number.parse::<u16>().is_err(){
            let _=server.child.kill();let _=server.child.wait();let _=reader.join();
            let errors=server.errors.take().unwrap().join().unwrap();
            panic!("isolated Xvfb did not create its socket; use a private writable /tmp mount when WSLg owns it: {}",String::from_utf8_lossy(&errors));
        }
        reader.join().unwrap();
        server
    }
    fn connection(&self)->XConnection { test_connection(self.number.parse().unwrap()) }
}
fn test_connection(number:u16)->XConnection {
    // Dedicated Xvfb -ac connection. Do not read a user's Xauthority file.
    let (inner,_)=DefaultStream::from_unix_stream(local_stream(number).unwrap()).unwrap();
    RustConnection::connect_to_stream(BoundedStream {inner,deadline:Mutex::new(Instant::now()+REQUEST_BUDGET),dead:Default::default()},0).unwrap()
}
fn selected(number:&str)->DedicatedWindow {
    DedicatedWindow {foreground:false,desktop_name:format!("x11:{number}"),executable:fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
        class_name:"BridgeFixture".into(),title:"Approved fixture".into()}
}
fn create(connection:&XConnection,parent:Window,id:Window,title:&str,color:u32,composite:bool) {
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    connection.create_window(x11rb::COPY_DEPTH_FROM_PARENT,id,parent,20,20,220,140,0,WindowClass::INPUT_OUTPUT,0,
        &CreateWindowAux::new().background_pixel(color).event_mask(EventMask::BUTTON_PRESS|EventMask::BUTTON_RELEASE|EventMask::KEY_PRESS|EventMask::KEY_RELEASE))
        .unwrap().check().unwrap();
    connection.change_property8(PropMode::REPLACE,id,AtomEnum::WM_CLASS,AtomEnum::STRING,b"fixture\0BridgeFixture\0").unwrap().check().unwrap();
    connection.change_property8(PropMode::REPLACE,id,AtomEnum::WM_NAME,AtomEnum::STRING,title.as_bytes()).unwrap().check().unwrap();
    if composite { connection.composite_redirect_window(id,x11rb::protocol::composite::Redirect::AUTOMATIC).unwrap().check().unwrap(); }
    connection.map_window(id).unwrap().check().unwrap();
    let gc=connection.generate_id().unwrap();
    connection.create_gc(gc,id,&CreateGCAux::new().foreground(color)).unwrap().check().unwrap();
    connection.poly_fill_rectangle(id,gc,&[Rectangle{x:0,y:0,width:220,height:140}]).unwrap().check().unwrap();
    connection.free_gc(gc).unwrap().check().unwrap();
}
fn focus(connection:&XConnection,window:Window) {
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    connection.set_input_focus(InputFocus::PARENT,window,x11rb::CURRENT_TIME).unwrap().check().unwrap();
}
fn drain(connection:&XConnection)->Vec<Event> {
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    connection.get_input_focus().unwrap().reply().unwrap();
    let mut events=Vec::new();
    while let Some(event)=connection.poll_for_event().unwrap(){events.push(event);}
    events
}
fn drag_messages(c:&XConnection,atom:Atom,window:Window,cookie:u32)->Vec<[u32;3]>{
    let mut gesture_id=None;
    drain(c).into_iter().filter_map(|event|{
        let Event::ClientMessage(event)=event else{return None};
        if event.type_!=atom{return None}
        assert_eq!((event.window,event.format),(window,32));
        let [stamp,phase,x,y,id]=event.data.as_data32();
        assert_eq!(stamp,cookie);
        assert_ne!(id,0);
        assert_eq!(*gesture_id.get_or_insert(id),id);
        Some([phase,x,y])
    }).collect()
}
fn options()->SnapshotOptions {SnapshotOptions {tree:true,screenshot:true,maximum:80}}

#[test]
fn isolated_x11_capture_actions_and_replacement_stay_on_the_approved_window() {
    let server=Server::start();let connection=server.connection();let root=connection.setup().roots[0].root;
    let target=connection.generate_id().unwrap();let excluded=connection.generate_id().unwrap();
    create(&connection,root,target,"Approved fixture",0xff0000,true);
    // This opaque green sibling covers the red selected window. A root crop
    // would expose the sibling; the named selected-window pixmap stays red.
    create(&connection,root,excluded,"EXCLUDED PRIVATE FIXTURE",0x00ff00,false);
    focus(&connection,target);
    let mut native=Native::from_connection(&selected(&server.number),server.connection(),0).unwrap();
    let snapshot=native.snapshot(options()).unwrap();
    if native.cua.is_none() {
        assert!(snapshot.elements.is_empty() && snapshot.screenshot.is_none());
        assert_eq!(native.capabilities().actions,&["wait"]);
        assert_eq!(snapshot.screenshot_status,"unsupported_cua_runtime_unavailable");
        return;
    }
    assert_eq!(snapshot.elements.len(),1);
    assert_eq!(snapshot.elements[0]["name"],"Approved fixture");
    assert!(!serde_json::to_string(&snapshot.elements).unwrap().contains("EXCLUDED"));
    assert_eq!(snapshot.screenshot_status,"captured_cua_selected_window");
    let shot=snapshot.screenshot.unwrap();
    assert_eq!(shot["source"],"cua_x11_composite_exact");
    assert_eq!(shot["width"],220);
    assert_eq!(shot["height"],140);
    focus(&connection,excluded);
    assert_eq!(native.inspect().err().unwrap().to_string(),"WINDOW_FOREGROUND_REQUIRED");
    focus(&connection,target);
    native.snapshot(options()).unwrap();
    connection.destroy_window(target).unwrap().check().unwrap();
    create(&connection,root,target,"Approved fixture",0xff0000,true);
    focus(&connection,target);
    assert_eq!(native.action(&Action::Click{selector:"control:1".into()},&||true).unwrap_err().to_string(),"WINDOW_IDENTITY_CHANGED");
    assert!(native.inspect().is_err(),"same XID/title/process must not renew consent after destruction");
}

#[test]
fn isolated_x11_uncomposited_and_foreign_children_fail_without_capture_fallback() {
    let server=Server::start();let connection=server.connection();let root=connection.setup().roots[0].root;
    let target=connection.generate_id().unwrap();
    create(&connection,root,target,"Approved fixture",0xff0000,false);focus(&connection,target);
    let mut native=Native::from_connection(&selected(&server.number),server.connection(),0).unwrap();
    let snapshot=native.snapshot(options()).unwrap();
    assert!(snapshot.screenshot.is_none());
    assert_eq!(snapshot.screenshot_status,if native.cua.is_some(){"unsupported_cua_exact_capture_refused"}else{"unsupported_cua_runtime_unavailable"});
    if native.cua.is_some(){
        let mut foreign=Foreign::start(&server.number,target);
        assert_eq!(native.snapshot(options()).err().unwrap().to_string(),"CUA_OPERATION_REFUSED");
        foreign.stop();
    }
}

struct Foreign { child:Child }
impl Foreign {
    fn start(display:&str,parent:Window)->Self {
        let child=Command::new(std::env::current_exe().unwrap())
            .args(["--exact","window_inspection::portable::native::tests::x11_foreign_child_fixture","--nocapture"])
            .env("AGENT_BRIDGE_TEST_X11_DISPLAY",display).env("AGENT_BRIDGE_TEST_X11_PARENT",parent.to_string())
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let mut fixture=Self{child};let output=fixture.child.stdout.take().unwrap();
        let (send,receive)=std::sync::mpsc::channel();
        std::thread::spawn(move||{for line in std::io::BufReader::new(output).lines(){if line.ok().as_deref()==Some("X11_FOREIGN_READY"){let _=send.send(());}}});
        receive.recv_timeout(Duration::from_secs(5)).expect("foreign process did not create its fixture child");fixture
    }
    fn stop(&mut self){
        if let Some(mut input)=self.child.stdin.take(){let _=input.write_all(b"x");}
        let deadline=Instant::now()+Duration::from_secs(2);
        loop {match self.child.try_wait(){Ok(Some(status))=>{assert!(status.success());return;},Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(10)),_=>panic!("owned foreign fixture did not exit")}}
    }
}
impl Drop for Foreign {fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}

/// Child fixture for the isolated X11 regression; an ordinary run returns.
#[test]
fn x11_foreign_child_fixture() {
    let Ok(number)=std::env::var("AGENT_BRIDGE_TEST_X11_DISPLAY") else {return};
    let number=number.parse::<u16>().unwrap();
    let parent=std::env::var("AGENT_BRIDGE_TEST_X11_PARENT").unwrap().parse::<u32>().unwrap();
    let connection=test_connection(number);let child=connection.generate_id().unwrap();
    create(&connection,parent,child,"FOREIGN SECRET",0x0000ff,false);
    println!("X11_FOREIGN_READY");std::io::stdout().flush().unwrap();
    let _=std::io::stdin().read(&mut [0u8;1]);
}

#[test]
fn refuse_real_xwayland_before_reading_the_focused_window() {
    let Ok(value) = std::env::var("AGENT_BRIDGE_TEST_XWAYLAND") else { return };
    let number = value.parse::<u16>().unwrap();
    assert_eq!(std::env::var("DISPLAY").unwrap(), format!(":{number}"));
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        assert!(session_display(&selected(&value)).unwrap_err().to_string().starts_with("WINDOW_WAYLAND_UNSUPPORTED"));
    }
    let (connection, _) = x11rb::connect(Some(&format!(":{number}"))).unwrap();
    assert!(require_native_x11(&connection).unwrap_err().to_string().starts_with("WINDOW_WAYLAND_UNSUPPORTED"));
}

// The native test process owns only red/green disposable Xvfb windows.
#[test]
#[ignore = "requires the pinned Cua runtime and exact image proof"]
fn scoped_x11_cua_capture_crosses_real_gateway() {
    let path=std::env::var_os("AB_CUA_X11_TEST_PNG").expect("absolute image proof output");
    use agent_bridge_gateway::{GatewayConfig,McpGateway};
    use base64::{engine::general_purpose::STANDARD,Engine as _};
    let server=Server::start();
    let connection=server.connection();
    let root=connection.setup().roots[0].root;
    let approved=connection.generate_id().unwrap();
    let unrelated=connection.generate_id().unwrap();
    create(&connection,root,approved,"Approved fixture",0xff0000,true);
    create(&connection,root,unrelated,"EXCLUDED fixture",0x00ff00,false);
    focus(&connection,approved);
    let selection=selected(&server.number);
    let mut native=Native::from_connection(&selection,server.connection(),0).unwrap();
    let approved_identity=native.inspect().unwrap().identity;
    let mut catalog=Vec::new();let mut handlers=ToolMapHandler::new();
    attach(LocalApproval{session:Session{selection:selection.clone(),backend:Box::new(native),approved_identity,ticket:None,observation:None,workstation:None}},
        &mut catalog,&mut handlers);
    let gateway=McpGateway::new(GatewayConfig::new("x11-cua-fixture","1"),catalog,handlers);
    let call=|name,args|{
        let raw=serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":1,
            "method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()).unwrap();
        assert_ne!(raw["result"]["isError"],true,"{raw}");
        serde_json::from_str::<Value>(raw["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let list=call("desktop_ui_windows",json!({}));
    let result=call("desktop_ui_snapshot",json!({"window_id":list[0]["window_id"],
        "include_tree":false,"include_screenshot":true}));
    assert_eq!(result["screenshot_status"],"captured_cua_selected_window","{result}");
    let shot=&result["screenshot"];
    assert_eq!(shot["source"],"cua_x11_composite_exact");
    assert_eq!((shot["width"].as_u64(),shot["height"].as_u64()),(Some(220),Some(140)));
    std::fs::write(path,STANDARD.decode(shot["data_base64"].as_str().unwrap()).unwrap()).unwrap();
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    assert_eq!(connection.get_input_focus().unwrap().reply().unwrap().focus,approved);
    let list=call("desktop_ui_windows",json!({}));
    let id=list[0]["window_id"].clone();
    let observe=||call("desktop_ui_snapshot",json!({"window_id":id,"include_tree":true,"include_screenshot":false}));
    let scope=observe();
    assert_eq!(scope["elements"][0]["name"],"Approved fixture");
    drain(&connection);
    let click=json!({"window_id":id,"computer_observation_id":scope["computer_observation_id"],
        "action":"click","selector":scope["elements"][0]["ref"],"observe_after":"none"});
    let receipt=call("desktop_ui_action",click.clone());
    assert_eq!(receipt["transport"],"cua_x11_send_event_exact_window");
    assert_eq!(receipt["effect_verified"],false);
    let events=drain(&connection);
    assert!(events.iter().any(|e|matches!(e,Event::ButtonPress(e) if e.event==approved)));
    assert!(events.iter().any(|e|matches!(e,Event::ButtonRelease(e) if e.event==approved)));
    let replay=serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":2,
        "method":"tools/call","params":{"name":"desktop_ui_action","arguments":click}})).unwrap()).unwrap();
    assert_eq!(replay["result"]["isError"],true);
    assert!(drain(&connection).is_empty());
    let list=call("desktop_ui_windows",json!({}));
    let key_scope=call("desktop_ui_snapshot",json!({"window_id":list[0]["window_id"],"include_tree":true}));
    let keys=call("desktop_ui_action",json!({"window_id":list[0]["window_id"],
        "computer_observation_id":key_scope["computer_observation_id"],"action":"send_keys",
        "selector":key_scope["elements"][0]["ref"],"keys":"Enter","observe_after":"none"}));
    assert_eq!(keys["effect_verified"],false);
    let events=drain(&connection);
    assert!(events.iter().any(|e|matches!(e,Event::KeyPress(e) if e.event==approved)));
    assert!(events.iter().any(|e|matches!(e,Event::KeyRelease(e) if e.event==approved)));

    let wheel_ticket=call("desktop_ui_windows",json!({}));
    let id=wheel_ticket[0]["window_id"].clone();
    let wheel_scope=call("desktop_ui_snapshot",json!({"window_id":id,"include_tree":true}));
    let wheel=call("desktop_ui_action",json!({"window_id":id,
        "computer_observation_id":wheel_scope["computer_observation_id"],"action":"scroll",
        "selector":wheel_scope["elements"][0]["ref"],"direction":"down","observe_after":"none"}));
    assert_eq!(wheel["effect_verified"],false);
    let events=drain(&connection);
    let offset=events.iter().filter(|e|matches!(e,Event::ButtonPress(e) if e.event==approved && e.detail==5)).count()*8;
    assert_eq!(offset,8,"the fixture received exactly one downward wheel step");
    assert_eq!(events.iter().filter(|e|matches!(e,Event::ButtonRelease(e) if e.event==approved && e.detail==5)).count(),1);
    assert!(events.iter().all(|e|!matches!(e,Event::ButtonPress(e) if e.event!=approved)));
    // The fixture's content moves by its one 8px step, verified separately through Cua capture.
    let marker=connection.generate_id().unwrap();
    connection.create_gc(marker,approved,&CreateGCAux::new().foreground(0x0000ff)).unwrap().check().unwrap();
    connection.poly_fill_rectangle(approved,marker,&[Rectangle{x:0,y:offset as i16,width:220,height:1}]).unwrap().check().unwrap();
    connection.free_gc(marker).unwrap().check().unwrap();
    let ticket=call("desktop_ui_windows",json!({}));
    let moved=call("desktop_ui_snapshot",json!({"window_id":ticket[0]["window_id"],
        "include_tree":false,"include_screenshot":true}));
    let path=std::env::var_os("AB_CUA_X11_SCROLL_PNG").expect("absolute scrolled image proof output");
    std::fs::write(path,STANDARD.decode(moved["screenshot"]["data_base64"].as_str().unwrap()).unwrap()).unwrap();

    let atom=connection.intern_atom(false,b"_AGENT_BRIDGE_CUA_WINDOW_DRAG_V1").unwrap().reply().unwrap().atom;
    let cookie=219u32;
    connection.change_property32(PropMode::REPLACE,approved,atom,AtomEnum::CARDINAL,&[cookie]).unwrap().check().unwrap();
    let drag_ticket=call("desktop_ui_windows",json!({}));
    let drag_id=drag_ticket[0]["window_id"].clone();
    let drag_scope=call("desktop_ui_snapshot",json!({"window_id":drag_id,"include_tree":true}));
    assert_eq!(drag_scope["drag_client_bounds"],json!([220,140]),"only the observed opt-in permits dragging");
    let drag=json!({"window_id":drag_id,"computer_observation_id":drag_scope["computer_observation_id"],
        "action":"drag","from_x":30,"from_y":40,"to_x":130,"to_y":80,"observe_after":"none"});
    assert_eq!(call("desktop_ui_action",drag.clone())["effect_verified"],false);
    let gestures=drag_messages(&connection,atom,approved,cookie);
    assert_eq!(gestures.first(),Some(&[0,30,40]));
    assert_eq!(gestures.last(),Some(&[2,130,80]));
    assert_eq!(gestures.iter().filter(|p|p[0]==1).count(),4);
    let replay=serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":4,
        "method":"tools/call","params":{"name":"desktop_ui_action","arguments":drag}})).unwrap()).unwrap();
    assert_eq!(replay["result"]["isError"],true);
    assert!(drag_messages(&connection,atom,approved,cookie).is_empty());
    // The opted-in fixture commits the object location only on a valid Drop.
    let [_,x,y]=*gestures.last().unwrap();
    let marker=connection.generate_id().unwrap();
    connection.create_gc(marker,approved,&CreateGCAux::new().foreground(0x00ffff)).unwrap().check().unwrap();
    connection.poly_fill_rectangle(approved,marker,&[Rectangle{x:x as i16,y:y as i16,width:6,height:6}]).unwrap().check().unwrap();
    connection.free_gc(marker).unwrap().check().unwrap();
    let ticket=call("desktop_ui_windows",json!({}));
    let moved=call("desktop_ui_snapshot",json!({"window_id":ticket[0]["window_id"],
        "include_tree":false,"include_screenshot":true}));
    let path=std::env::var_os("AB_CUA_X11_DRAG_PNG").expect("absolute drop image proof output");
    std::fs::write(path,STANDARD.decode(moved["screenshot"]["data_base64"].as_str().unwrap()).unwrap()).unwrap();

    // Separate local approval on the same fixture, but STOP the private worker during motion.
    let mut stopped=Native::from_connection(&selection,server.connection(),0).unwrap();
    stopped.snapshot(SnapshotOptions{tree:true,screenshot:false,maximum:8}).unwrap();
    let control=stopped.observation.as_ref().unwrap().0.test_control();
    let mut phases=Vec::new();
    std::thread::scope(|scope|{
        let operation=scope.spawn(move||stopped.action(&Action::Drag{from:(25,30),to:(180,100)},&||true));
        let limit=Instant::now()+Duration::from_secs(1);
        while !phases.iter().any(|p:&[u32;3]|p[0]==1) && Instant::now()<limit{
            phases.extend(drag_messages(&connection,atom,approved,cookie));
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(phases.iter().any(|p|p[0]==1),"STOP must occur after actual movement");
        control.cancel().unwrap();
        assert_eq!(operation.join().unwrap().unwrap_err().to_string(),"WINDOW_ACTION_OUTCOME_UNCERTAIN");
    });
    phases.extend(drag_messages(&connection,atom,approved,cookie));
    assert_eq!(phases.first(),Some(&[0,25,30]));
    assert_eq!(phases.last(),Some(&[3,0,0]));
    assert!(phases.iter().all(|p|p[0]!=2),"stopped gesture must never drop");

    connection.change_property32(PropMode::REPLACE,approved,atom,AtomEnum::CARDINAL,&[0]).unwrap().check().unwrap();
    let ticket=call("desktop_ui_windows",json!({}));
    let unoffered=call("desktop_ui_snapshot",json!({"window_id":ticket[0]["window_id"],"include_tree":true}));
    assert!(unoffered["drag_client_bounds"].is_null());
    assert!(!unoffered["supported_actions"].as_array().unwrap().contains(&json!("drag")));

    use std::os::{linux::net::SocketAddrExt,unix::net::{SocketAddr,UnixListener}};
    let edit_atom=connection.intern_atom(false,b"_AGENT_BRIDGE_CUA_WINDOW_EDIT_V1").unwrap().reply().unwrap().atom;
    let edit_cookie=851u32;
    let socket_address=SocketAddr::from_abstract_name(format!("agent-bridge.cua.x11.edit.1.{}.{}.{}",server.child.id(),approved,edit_cookie)).unwrap();
    let endpoint=UnixListener::bind_addr(&socket_address).unwrap();
    connection.change_property32(PropMode::REPLACE,approved,edit_atom,AtomEnum::CARDINAL,&[edit_cookie]).unwrap().check().unwrap();
    let ticket=call("desktop_ui_windows",json!({}));
    let edit_id=ticket[0]["window_id"].clone();
    let optin=call("desktop_ui_snapshot",json!({"window_id":edit_id,"include_tree":true}));
    assert_eq!(optin["window_edit_selector"],"window:edit");
    let value="étoile privée";
    let command=json!({"window_id":edit_id,"computer_observation_id":optin["computer_observation_id"],
        "action":"set_value","selector":"window:edit","value":value,"observe_after":"none"});
    std::thread::scope(|scope|{
        let app=scope.spawn(||{
            endpoint.set_nonblocking(true).unwrap();
            let until=Instant::now()+Duration::from_secs(2);
            let mut peer=loop{
                match endpoint.accept(){
                    Ok((peer,_))=>break peer,
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock && Instant::now()<until=>{
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    other=>panic!("app did not receive the edit: {other:?}"),
                }
            };
            peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut message=Vec::new();
            (&mut peer).take(1035).read_to_end(&mut message).unwrap();
            assert_eq!(&message[..4],&approved.to_le_bytes());
            assert_eq!(&message[4..8],&edit_cookie.to_le_bytes());
            assert_eq!(&message[8..10],&(value.len() as u16).to_le_bytes());
            let mut app_fields=["initial entry".to_owned(),"unchanged sibling".to_owned()];
            app_fields[0]=String::from_utf8(message[10..].to_vec()).unwrap();
            peer.write_all(&[u8::from(app_fields[0].as_bytes()==&message[10..])]).unwrap();
            app_fields
        });
        let result=call("desktop_ui_action",command.clone());
        assert_eq!(result["effect_verified"],true);
        assert!(!result.to_string().contains(value));
        assert_eq!(app.join().unwrap(),[value,"unchanged sibling"]);
    });
    let replay=serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":5,
        "method":"tools/call","params":{"name":"desktop_ui_action","arguments":command}})).unwrap()).unwrap();
    assert_eq!(replay["result"]["isError"],true);
    let mut halted=Native::from_connection(&selection,server.connection(),0).unwrap();
    halted.snapshot(SnapshotOptions{tree:true,screenshot:false,maximum:8}).unwrap();
    halted.observation.as_ref().unwrap().0.test_control().cancel().unwrap();
    assert!(halted.action(&Action::SetValue{selector:"window:edit".into(),value:"do not send".into()},&||true).is_err());
    assert_eq!(endpoint.accept().unwrap_err().kind(),io::ErrorKind::WouldBlock);

    let child=connection.generate_id().unwrap();
    create(&connection,approved,child,"Owned child",0xff0000,false);
    let list=call("desktop_ui_windows",json!({}));
    let child_scope=call("desktop_ui_snapshot",json!({"window_id":list[0]["window_id"],"include_tree":true}));
    let row=child_scope["elements"].as_array().unwrap().iter().find(|row|row["name"]=="Owned child").unwrap();
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    connection.destroy_window(child).unwrap().check().unwrap();
    create(&connection,approved,child,"Owned child",0xff0000,false);
    drain(&connection);
    let stale=serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":3,
        "method":"tools/call","params":{"name":"desktop_ui_action","arguments":{
            "window_id":list[0]["window_id"],"computer_observation_id":child_scope["computer_observation_id"],
            "action":"click","selector":row["ref"],"observe_after":"none"
        }}})).unwrap()).unwrap();
    assert_eq!(stale["result"]["isError"],true);
    assert!(!drain(&connection).iter().any(|e|matches!(e,Event::ButtonPress(_)|Event::ButtonRelease(_))));
    connection.destroy_window(child).unwrap().check().unwrap();

    let mut foreign=Foreign::start(&server.number,approved);
    let list=call("desktop_ui_windows",json!({}));
    let blocked=call("desktop_ui_snapshot",json!({"window_id":list[0]["window_id"],
        "include_tree":false,"include_screenshot":true}));
    assert_eq!(blocked["screenshot_status"],"unsupported_cua_exact_capture_refused","{blocked}");
    assert!(blocked.get("screenshot").is_none());
    foreign.stop();
    connection.stream().budget(REQUEST_BUDGET).unwrap();
    assert_eq!(connection.get_input_focus().unwrap().reply().unwrap().focus,approved);
}
