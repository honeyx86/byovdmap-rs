pub fn opt_str_to_wide(ostr: Option<String>) -> Option<Vec<u16>> {
    ostr.map(|s|to_wide(&s))
}


pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}