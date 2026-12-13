// Copyright 2026 Agent Bridge contributors. Apache-2.0.
//! Shared syntax checks for native Git readers. No filesystem access.
use std::io;

pub(crate) const HEAD_MAX: usize = 512;
pub(crate) const CONFIG_MAX: usize = 64 * 1024;
const MAX_REF: usize = 256;
pub(crate) fn invalid(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
pub(crate) fn unsupported(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::Unsupported,s)}

pub(crate) fn valid_segment(s:&str)->bool{
    if s.is_empty() || s=="." || s==".." || s.ends_with('.') || s.ends_with(' ')
        || s.len()>255 || s.chars().any(|c|c.is_control()||"<>:\"/\\|?*".contains(c))
    {return false;}
    let stem=s.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$"){return false;}
    !(stem.len()==4 && (stem.starts_with("COM")||stem.starts_with("LPT"))
      && matches!(stem.as_bytes()[3],b'1'..=b'9'))
}
pub(crate) fn valid_ref(r:&str)->io::Result<()>{
    let Some(rest)=r.strip_prefix("refs/heads/") else{
        return Err(invalid("HEAD ref outside supported refs/heads namespace"));
    };
    if r.len()>MAX_REF || rest.is_empty() || r.contains("..")||r.contains("@{")
        || rest.ends_with('/') || rest.split('/').count()>16 {
        return Err(invalid("invalid Git reference structure"));
    }
    for seg in rest.split('/'){
        if !valid_segment(seg)||seg.starts_with('.')||seg.ends_with(".lock")
            || !seg.bytes().all(|c|c.is_ascii_alphanumeric()||
                matches!(c,b'-'|b'_'|b'.'|b'+')){
            return Err(invalid("unsupported Git reference name"));
        }
    }
    Ok(())
}
pub(crate) fn parse_oid(raw:&str,digits:usize)->io::Result<String>{
    if raw.len()!=digits || !raw.bytes().all(|b|b.is_ascii_hexdigit())
        || raw.bytes().all(|b|b==b'0'){
        return Err(invalid("invalid Git object ID"));
    }
    Ok(raw.to_ascii_lowercase())
}
pub(crate) fn text(bytes:&[u8],maximum:usize)->io::Result<&str>{
    if bytes.len()>maximum || bytes.contains(&0){
        return Err(invalid("Git metadata size/encoding invalid"));
    }
    std::str::from_utf8(bytes).map_err(|_|invalid("Git metadata must be UTF-8"))
}
pub(crate) fn single_line(bytes:&[u8],limit:usize)->io::Result<&str>{
    let line=text(bytes,limit)?;
    let line=line.strip_suffix("\r\n").or_else(||line.strip_suffix('\n')).unwrap_or(line);
    if line.is_empty()||line.contains('\r')||line.contains('\n'){return Err(invalid("invalid Git line"));}
    Ok(line)
}

// Only standard Git config required for reference-format recognition. Unrelated
// sections, including quoted remote/branch sections, are ignored; include
// directives and unknown ref-format extensions are rejected.
pub(crate) fn object_width(bytes:&[u8])->io::Result<usize>{
    let config=text(bytes,CONFIG_MAX)?;
    let mut section=String::new();
    let mut version=None;
    let mut object="sha1";
    let mut storage="files";
    #[cfg(unix)]
    let mut extensions=std::collections::BTreeSet::new();
    for line in config.lines(){
        let line=line.trim();
        if line.is_empty()||line.starts_with('#')||line.starts_with(';'){continue;}
        #[cfg(unix)]
        if line.ends_with('\\') || line.contains('\r') {
            return Err(unsupported("Multiline Git config unsupported"));
        }
        if line.starts_with('['){
            if !line.ends_with(']'){return Err(unsupported("unsupported Git config section syntax"));}
            let inside=line[1..line.len()-1].trim();
            section=inside.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            #[cfg(unix)]
            if section.contains('.') || inside.contains(['[', ']'])
                || (matches!(section.as_str(),"extensions"|"core") && inside.len()!=section.len()) {
                return Err(unsupported("Ambiguous Git config section"));
            }
            if section.is_empty()||section=="include"||section=="includeif"{
                return Err(unsupported("Git include or unknown section not supported"));
            }
            if (section=="extensions"||section=="core")&&inside.contains('"'){
                return Err(unsupported("subsection altering Git format unsupported"));
            }
            continue;
        }
        let (key,value)=line.split_once('=')
            .ok_or_else(||unsupported("implicit Git config values unsupported"))?;
        let key=key.trim().to_ascii_lowercase();
        let val=value.trim();
        #[cfg(unix)]
        match (section.as_str(),key.as_str()) {
            ("core","worktree") | ("core","bare") if key=="worktree" || !val.eq_ignore_ascii_case("false") =>
                return Err(unsupported("Only a local non-bare worktree is supported")),
            ("core","repositoryformatversion") if version.is_some() =>
                return Err(unsupported("Duplicate Git repository version")),
            ("extensions",_) if !matches!(key.as_str(),"objectformat"|"refstorage")
                || !extensions.insert(key.clone()) =>
                return Err(unsupported("Unsupported or duplicate Git extension")),
            _=>{}
        }
        if section=="extensions"{
            if val.contains('"')||val.contains('\\')||val.contains(';')||val.contains('#'){
                return Err(unsupported("complex Git extension configuration"));
            }
            match key.as_str(){
                "refstorage"=>storage=val,
                "objectformat"=>object=val,
                "worktreeconfig"|"relativeworktrees"|"partialclone"|"preciousobjects"=>{},
                _=>return Err(unsupported("unknown Git extension")),
            }
        }else if section=="core"&&key=="repositoryformatversion"{
            version=Some(val.parse::<u32>().map_err(|_|unsupported("invalid repository version"))?);
        }else if key=="refstorage"||key=="objectformat"{
            return Err(unsupported("ref format value outside extensions section"));
        }
    }
    #[cfg(unix)]
    if !extensions.is_empty() && version!=Some(1) {
        return Err(unsupported("Git extensions require repository version 1"));
    }
    if version.is_none()||version.unwrap()>1||!storage.eq_ignore_ascii_case("files"){
        return Err(unsupported("unsupported or reftable Git ref storage"));
    }
    if object.eq_ignore_ascii_case("sha1"){Ok(40)}
    else if object.eq_ignore_ascii_case("sha256")&&version==Some(1){Ok(64)}
    else{Err(unsupported("unknown Git object format"))}
}
