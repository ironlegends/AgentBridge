//! One QuickJS module in a fresh, fuel-metered Wasm store. No WASI, module
//! loader, log sink or clock. The only import with effects brokers a typed read.
use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::io::Read;
use wasmi::{Caller, Config, Engine, Error, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

struct Host<F> {
    limits: StoreLimits,
    read: F,
    reply: Vec<u8>,
}

fn invalid() -> Error { Error::new("guest request refused") }

fn request<F: FnMut(Value) -> Option<Value>>(
    mut caller: Caller<'_, Host<F>>, np: u32, nl: u32, ap: u32, al: u32,
) -> Result<u32, Error> {
    if nl != 4 || al > 4096 { return Err(invalid()); }
    let memory = caller.get_export("memory").and_then(|m| m.into_memory()).ok_or_else(invalid)?;
    let mut name = [0; 4];
    memory.read(&caller, np as usize, &mut name).map_err(|_| invalid())?;
    if name != *b"read" { return Err(invalid()); }
    let mut input = vec![0; al as usize];
    memory.read(&caller, ap as usize, &mut input).map_err(|_| invalid())?;
    let args = serde_json::from_slice(&input).map_err(|_| invalid())?;
    let host = caller.data_mut();
    let value = (host.read)(args).ok_or_else(invalid)?;
    host.reply = serde_json::to_vec(&json!({"ok":value})).map_err(|_| invalid())?;
    Ok(host.reply.len() as u32)
}

fn reply<F>(mut caller: Caller<'_, Host<F>>, ptr: u32) -> Result<(), Error> {
    let memory = caller.get_export("memory").and_then(|m| m.into_memory()).ok_or_else(invalid)?;
    let data = std::mem::take(&mut caller.data_mut().reply);
    memory.write(&mut caller, ptr as usize, &data).map_err(|_| invalid())
}

pub(super) fn run<F: FnMut(Value) -> Option<Value> + 'static>(source: &str, read: F) -> Option<Value> {
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let mut wasm = Vec::with_capacity(tessera_quickjs_wasm::WASM_LEN);
    GzDecoder::new(tessera_quickjs_wasm::WASM_GZ).take(tessera_quickjs_wasm::WASM_LEN as u64 + 1)
        .read_to_end(&mut wasm).ok()?;
    if wasm.len() != tessera_quickjs_wasm::WASM_LEN { return None; }
    let module = Module::new(&engine, &wasm[..]).ok()?;
    let limits = StoreLimitsBuilder::new().memory_size(32 << 20).build();
    let mut store = Store::new(&engine, Host { limits, read, reply: vec![] });
    store.limiter(|host| &mut host.limits);
    // Account for QuickJS parsing and transforming eight bounded UTF-8
    // documents as well as the program. The process has a separate deadline.
    store.set_fuel(360_000_000).ok()?;
    let mut linker = Linker::new(&engine);
    linker.func_wrap("env","__rquickjs_host_now_us", || 0.0_f64).ok()?;
    linker.func_wrap("env","tessera_log", |_: u32, _: u32| ()).ok()?;
    linker.func_wrap("env","tessera_host",request::<F>).ok()?;
    linker.func_wrap("env","tessera_reply",reply::<F>).ok()?;
    let vm = linker.instantiate_and_start(&mut store, &module).ok()?;
    let mem = vm.get_memory(&store, "memory")?;
    let alloc = vm.get_typed_func::<u32,u32>(&store, "buf_alloc").ok()?;
    let mut put = |s: &str| {
        let len = s.len() as u32;
        let ptr = alloc.call(&mut store, len).ok()?;
        mem.write(&mut store, ptr as usize, s.as_bytes()).ok()?;
        Some((ptr, len))
    };
    let (np, nl) = put("read.js")?;
    let (sp, sl) = put(&format!(r#"
        export function main() {{
          const bridge = {{ {} }};
          const result = (() => {{
            {source}
          }})();
          if (result === undefined || typeof result?.then === "function") throw Error();
          return result;
        }}"#, super::sdk()))?;
    let (fp, fl) = put("main")?;
    let (cp, cl) = put("{}")?;
    let load = vm.get_typed_func::<(u32,u32,u32,u32,u32),u32>(&store, "load").ok()?;
    if load.call(&mut store, (np,nl,sp,sl,12 << 20)).ok()? != 0 { return None; }
    let call = vm.get_typed_func::<(u32,u32,u32,u32,u32,u32),u32>(&store, "call").ok()?;
    if call.call(&mut store, (fp,fl,cp,cl,4,0)).ok()? != 0 { return None; }
    let mut property = |name| vm.get_typed_func::<(),u32>(&store,name).ok()?.call(&mut store,()).ok();
    let len = property("out_len")? as usize;
    if len > super::MAX_OUTPUT { return None; }
    let ptr = property("out_ptr")? as usize;
    serde_json::from_slice(mem.data(&store).get(ptr..ptr.checked_add(len)?)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn synchronous_reads_compose_in_a_fresh_guest() {
        let output = run(r#"
            globalThis.mark = 1;
            return bridge.listDirectory("docs").entries.map(e =>
                bridge.readFile(e.path, 0, 1).content.toUpperCase());
        "#, |step| {
            match step["operation"].as_str()? {
                "list_directory" if step["path"] == "docs" => Some(json!({"entries":[{"path":"docs/a"},{"path":"docs/b"}]})),
                "read_file" if step["length"] == 1 => Some(json!({"content":step["path"]})),
                _ => None,
            }
        });
        assert_eq!(output, Some(json!(["DOCS/A","DOCS/B"])));
        let globals = run("return [typeof mark,typeof require,typeof process,typeof fetch,typeof Deno];", |_| None);
        assert_eq!(globals, Some(json!(vec!["undefined"; 5])));
    }

    #[test]
    fn aggregate_eight_bounded_documents_before_the_fuel_cutoff() {
        let result = run(r#"
            return Array.from({length:8},(_,i)=>{
                const lines=bridge.readFile('docs/'+i).content.toLowerCase().split('\n');
                return lines.filter(line=>line.includes('ready')).length;
            })
        "#, |_| Some(json!({"content":("Ready ".repeat(16)+"\n").repeat(100)})));
        assert_eq!(result, Some(json!(vec![100;8])));
    }

    #[test]
    fn no_data_on_trap_overflow_or_denied_call() {
        for code in ["for(;;){}", "return 'x'.repeat(100000)", "throw Error('private')",
            "try { bridge.fileInfo('x') } catch {} return 'ignore refusal'",
            "return new ArrayBuffer(1000000000)", "return Promise.resolve(123)"] {
            assert_eq!(run(code, |_| None), None, "{code}");
        }
    }
}
