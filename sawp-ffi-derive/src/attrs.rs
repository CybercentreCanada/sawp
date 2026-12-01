//! This module handles parsing of `#[sawp_ffi(...)]` attributes.)

use syn::{Token, punctuated::Punctuated};

/// Get sawp_ffi meta attributes
#[must_use]
pub fn get_ffi_meta(attr: &syn::Attribute) -> Vec<syn::Meta> {
    if !attr.path().is_ident("sawp_ffi") {
        return Vec::new();
    }

    attr.parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
        .map(Punctuated::into_iter)
        .map(Iterator::collect)
        .unwrap_or_default()
}

/// Get value of sawp_ffi(prefix) is set
#[must_use]
pub fn get_ffi_prefix(metas: &[syn::Meta]) -> Option<String> {
    for meta in metas {
        match meta {
            syn::Meta::NameValue(value) if value.path.is_ident("prefix") => match &value.value {
                syn::Expr::Lit(expr) => match &expr.lit {
                    syn::Lit::Str(s) => return Some(s.value()),
                    _ => panic!("sawp_ffi(prefix) expects string literal"),
                },
                _ => panic!("sawp_ffi(prefix) expects string literal"),
            },
            _ => (),
        }
    }
    None
}

/// Get value of sawp_ffi(flag) is set
#[must_use]
pub fn get_ffi_flag(metas: &[syn::Meta]) -> Option<syn::Type> {
    for meta in metas {
        match meta {
            syn::Meta::NameValue(value) if value.path.is_ident("flag") => {
                return Some(parse_expr_into_ty("flag", &value.value));
            }
            _ => (),
        }
    }
    None
}

/// Has given sawp_ffi attribute
#[must_use]
pub fn has_ffi_meta(attribute: &str, metas: &[syn::Meta]) -> bool {
    for meta in metas {
        match meta {
            syn::Meta::Path(word) if word.is_ident(attribute) => {
                return true;
            }
            _ => (),
        }
    }
    false
}

/// Has sawp_ffi(copy) attribute
#[must_use]
pub fn has_ffi_copy_meta(metas: &[syn::Meta]) -> bool {
    has_ffi_meta("copy", metas)
}

/// Has sawp_ffi(skip) attribute
#[must_use]
pub fn has_ffi_skip_meta(metas: &[syn::Meta]) -> bool {
    has_ffi_meta("skip", metas)
}

/// Has sawp_ffi(type_only) attribute
#[must_use]
pub fn has_ffi_type_only_meta(metas: &[syn::Meta]) -> bool {
    has_ffi_meta("type_only", metas)
}

fn parse_expr_into_ty(attr_name: &str, expr: &syn::Expr) -> syn::Type {
    if let syn::Expr::Lit(expr) = expr {
        parse_lit_into_ty(attr_name, &expr.lit)
    } else {
        panic!("expected attribute to be a string: {}", attr_name);
    }
}

fn parse_lit_into_ty(attr_name: &str, lit: &syn::Lit) -> syn::Type {
    if let syn::Lit::Str(lit) = lit {
        syn::parse_str(&lit.value())
            .unwrap_or_else(|_| panic!("couldn't parse value for {}: {:?}", attr_name, lit.value()))
    } else {
        panic!("expected attribute to be a string: {}", attr_name);
    }
}
