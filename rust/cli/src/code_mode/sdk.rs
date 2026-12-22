pub(super) const MAX_OUTPUT: usize = 16 * 1024;
pub(super) const MAX_SOURCE: usize = 8192;

// Public name, batch operation, required/optional parameters, return contract.
pub(super) const READS: [(&str, &str, &str, &str); 4] = [
    ("readFile", "read_file", "path,offset?,length?", "{content:string, total_lines:number, truncated:boolean}"),
    ("fileInfo", "file_info", "path", "{path:string, kind:string, bytes:number|null}"),
    ("listDirectory", "list_directory", "path", "{entries:{path:string,kind:string}[]}"),
    ("findFiles", "find_files", "path,pattern,max_results?", "{matches:{path:string}[],truncated:boolean}"),
];

pub(super) fn sdk() -> String {
    READS.map(|(name, op, params, _)| {
        let keys = params.replace('?', "");
        format!(r#"{name}({keys}){{return host("read",{{operation:"{op}",{keys}}})}}"#)
    }).join(",")
}
