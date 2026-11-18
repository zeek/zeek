//! Derive `From<T> for Val` for structs, producing `Val::Record` values with
//! each field converted via `Val::from`.
//!
//! The struct must carry a `#[zeek_record("type_name")]` attribute naming the
//! Zeek record type.
//!
//! ```no_run
//! use zeek_record_derive::IntoRecord;
//!
//! #[derive(IntoRecord)]
//! #[zeek_record("my_record")]
//! struct MyRecord {
//!     count: u32,
//!     flag: bool,
//! }
//!
//! let val: zeek_ffi::Val = MyRecord { count: 42, flag: true }.into();
//! ```
//!
//! # Attributes
//!
//! ## `#[zeek(rename = "name")]`
//!
//! Use a different field name in the Zeek record.
//!
//! ```no_run
//! # use zeek_record_derive::IntoRecord;
//! #[derive(IntoRecord)]
//! #[zeek_record("rec")]
//! struct Rec {
//!     #[zeek(rename = "TTL")]
//!     ttl: u32,
//! }
//!
//! let val: zeek_ffi::Val = Rec { ttl: 300 }.into();
//! ```
//!
//! ## `#[zeek(skip)]`
//!
//! Omit a field from the record.
//!
//! ```no_run
//! # use zeek_record_derive::IntoRecord;
//! #[derive(IntoRecord)]
//! #[zeek_record("rec")]
//! struct Rec {
//!     kept: u32,
//!     #[zeek(skip)]
//!     internal: u32,
//! }
//!
//! let val: zeek_ffi::Val = Rec { kept: 1, internal: 2 }.into();
//! ```
//!
//! ## `#[zeek(val)]`
//!
//! Pass through a field that is already a `Val` without calling `.into()`.
//!
//! ```no_run
//! # use zeek_record_derive::IntoRecord;
//! #[derive(IntoRecord)]
//! #[zeek_record("rec")]
//! struct Rec {
//!     #[zeek(val)]
//!     raw: zeek_ffi::Val<'static>,
//! }
//!
//! let val: zeek_ffi::Val = Rec { raw: zeek_ffi::Val::Bool(true) }.into();
//! ```
//!
//! ## `Option<T>` fields
//!
//! Optional fields are included only when `Some`.
//!
//! ```no_run
//! # use zeek_record_derive::IntoRecord;
//! #[derive(IntoRecord)]
//! #[zeek_record("rec")]
//! struct Rec {
//!     always: u32,
//!     maybe: Option<u32>,
//! }
//!
//! let val: zeek_ffi::Val = Rec { always: 1, maybe: None }.into();
//! ```

use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Lit, Meta, PathArguments, Type, parse_macro_input};

#[proc_macro_derive(IntoRecord, attributes(zeek_record, zeek))]
pub fn derive_into_record(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let Some(type_name) = extract_zeek_record_name(&input) else {
        return syn::Error::new_spanned(name, "#[zeek_record(\"...\")] attribute required")
            .to_compile_error()
            .into();
    };

    let Data::Struct(data) = &input.data else {
        return syn::Error::new_spanned(name, "IntoRecord can only be derived for structs")
            .to_compile_error()
            .into();
    };
    let Fields::Named(fields) = &data.fields else {
        return syn::Error::new_spanned(name, "IntoRecord requires named fields")
            .to_compile_error()
            .into();
    };

    let active_fields: Vec<_> = fields
        .named
        .iter()
        .filter(|f| !has_zeek_attr(f, "skip"))
        .filter_map(|f| Some((f, f.ident.as_ref()?)))
        .collect();

    let num_fields = active_fields.len();

    let field_pushes: Vec<_> = active_fields
        .iter()
        .map(|(f, ident)| {
            let key = zeek_field_name(f).unwrap_or_else(|| ident.to_string());
            let is_val = has_zeek_attr(f, "val");
            let is_option = is_option_type(&f.ty);

            let to_val = if is_val {
                quote! { v }
            } else {
                quote! { ::zeek_ffi::Val::from(v) }
            };

            if is_option {
                quote! {
                    if let Some(v) = rec.#ident {
                        fields.push((::std::borrow::Cow::Borrowed(#key), #to_val));
                    }
                }
            } else {
                let val_expr = if is_val {
                    quote! { rec.#ident }
                } else {
                    quote! { ::zeek_ffi::Val::from(rec.#ident) }
                };
                quote! {
                    fields.push((::std::borrow::Cow::Borrowed(#key), #val_expr));
                }
            }
        })
        .collect();

    let val_lifetime = input.generics.lifetimes().next().map_or_else(
        || quote! { 'static },
        |lt| {
            let lt = &lt.lifetime;
            quote! { #lt }
        },
    );

    let expanded = quote! {
        impl #impl_generics ::core::convert::From<#name #ty_generics> for ::zeek_ffi::Val<#val_lifetime> #where_clause {
            fn from(rec: #name #ty_generics) -> Self {
                let mut fields = Vec::with_capacity(#num_fields);
                #(#field_pushes)*
                ::zeek_ffi::Val::Record(
                    ::zeek_ffi::types::TypeId::new(#type_name),
                    fields,
                )
            }
        }
    };

    expanded.into()
}

fn extract_zeek_record_name(input: &DeriveInput) -> Option<String> {
    for attr in &input.attrs {
        if !attr.path().is_ident("zeek_record") {
            continue;
        }
        if let Meta::List(list) = &attr.meta {
            let token = list.tokens.clone().into_iter().next()?;
            if let proc_macro2::TokenTree::Literal(lit) = token {
                let s = lit.to_string();
                return Some(s.trim_matches('"').to_string());
            }
        }
    }
    None
}

fn has_zeek_attr(field: &syn::Field, name: &str) -> bool {
    field.attrs.iter().any(|attr| {
        if !attr.path().is_ident("zeek") {
            return false;
        }
        if let Meta::List(list) = &attr.meta {
            return list.tokens.to_string() == name;
        }
        false
    })
}

fn zeek_field_name(field: &syn::Field) -> Option<String> {
    for attr in &field.attrs {
        if !attr.path().is_ident("zeek") {
            continue;
        }
        if let Ok(Meta::NameValue(nv)) = attr.parse_args::<Meta>()
            && nv.path.is_ident("rename")
            && let syn::Expr::Lit(syn::ExprLit {
                lit: Lit::Str(s), ..
            }) = &nv.value
        {
            return Some(s.value());
        }
    }
    None
}

fn is_option_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else { return false };
    let Some(seg) = tp.path.segments.last() else {
        return false;
    };
    seg.ident == "Option" && matches!(seg.arguments, PathArguments::AngleBracketed(_))
}
