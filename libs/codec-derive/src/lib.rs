//! `#[derive(Options)]` for sing-box option structs.
//!
//! Struct attributes, `#[config(...)]`:
//! - `no_decode` / `no_encode`: write `Decode` / `Encode` by hand; the field table is still
//!   generated, so the hand-written code can call `decode_struct` and `encode_struct`;
//! - `omitempty`: a block of the native format, left out of the encoding while no member is set.
//!
//! Field attributes, `#[config(...)]`:
//! - `rename = "name"`: the JSON name, when it is not the field name;
//! - `flatten`: an embedded Go struct, its fields promoted into this one;
//! - `skip`: a field Go tags `json:"-"`;
//! - `always`: a field without `omitempty`;
//! - `reference = "kind"`: a field holding tags of other components, as Go's `reference:"kind"`.
//!
//! Every field, skipped ones included, is also walked for references by the generated
//! `References` impl.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{Data, DeriveInput, Fields, LitStr, parse_macro_input};

#[proc_macro_derive(Options, attributes(config))]
pub fn derive_options(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(input)
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}

struct Field {
    ident: syn::Ident,
    ty: syn::Type,
    name: String,
    flatten: bool,
    always: bool,
}

fn expand(input: DeriveInput) -> syn::Result<TokenStream2> {
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "generic option structs are not supported",
        ));
    }
    let mut no_decode = false;
    let mut no_encode = false;
    let mut omitempty = false;
    for attr in input
        .attrs
        .iter()
        .filter(|attr| attr.path().is_ident("config"))
    {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("no_decode") {
                no_decode = true;
            } else if meta.path.is_ident("no_encode") {
                no_encode = true;
            } else if meta.path.is_ident("omitempty") {
                omitempty = true;
            } else {
                return Err(meta.error("unknown struct attribute"));
            }
            Ok(())
        })?;
    }

    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "Options can only be derived for structs",
        ));
    };
    let named: Vec<&syn::Field> = match &data.fields {
        Fields::Named(named) => named.named.iter().collect(),
        Fields::Unit => Vec::new(),
        Fields::Unnamed(_) => {
            return Err(syn::Error::new_spanned(
                &input.ident,
                "tuple structs are not supported",
            ));
        }
    };

    let mut fields = Vec::new();
    let mut walks = Vec::new();
    for field in named {
        let ident = field.ident.clone().expect("named field");
        let mut name = ident.to_string().trim_start_matches("r#").to_string();
        let (mut flatten, mut skip, mut always) = (false, false, false);
        let mut reference = None;
        for attr in field
            .attrs
            .iter()
            .filter(|attr| attr.path().is_ident("config"))
        {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    name = meta.value()?.parse::<LitStr>()?.value();
                } else if meta.path.is_ident("flatten") {
                    flatten = true;
                } else if meta.path.is_ident("skip") {
                    skip = true;
                } else if meta.path.is_ident("always") {
                    always = true;
                } else if meta.path.is_ident("reference") {
                    let kind = meta.value()?.parse::<LitStr>()?;
                    reference = Some(reference_kind(&kind)?);
                } else {
                    return Err(meta.error("unknown field attribute"));
                }
                Ok(())
            })?;
        }
        walks.push(match reference {
            Some(kind) => quote! { ::ours_codec::RefTarget::push_refs(&self.#ident, ::ours_codec::RefKind::#kind, out); },
            None => quote! { ::ours_codec::References::references(&self.#ident, out); },
        });
        if !skip {
            fields.push(Field {
                ident,
                ty: field.ty.clone(),
                name,
                flatten,
                always,
            });
        }
    }

    let krate = quote!(::ours_codec);
    let node = quote!(#krate::__private::Node);
    let value = quote!(#krate::__private::Value);
    let ty = &input.ident;

    let mut collect = Vec::new();
    let mut decode_arms = Vec::new();
    let mut encode_arms = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        let index = u16::try_from(index).expect("too many fields");
        let ident = &field.ident;
        let name = &field.name;
        let field_ty = &field.ty;
        if field.flatten {
            collect.push(quote! {
                prefix.push(#index);
                <#field_ty as #krate::Fields>::collect_fields(out, depth + 1, prefix);
                prefix.pop();
            });
            decode_arms.push(quote! {
                #index => #krate::Fields::decode_field(&mut self.#ident, &path[1..], node, cx),
            });
            encode_arms.push(quote! {
                #index => #krate::Fields::encode_field(&self.#ident, &path[1..]),
            });
            continue;
        }
        collect.push(quote! {
            prefix.push(#index);
            out.push(#krate::FieldEntry { name: #name, depth, path: prefix.clone().into_boxed_slice() });
            prefix.pop();
        });
        decode_arms.push(quote! {
            #index => #krate::Decode::decode(&mut self.#ident, node, cx),
        });
        encode_arms.push(if field.always {
            quote! { #index => Some(#krate::Encode::encode(&self.#ident)), }
        } else {
            quote! {
                #index => (!#krate::Encode::is_empty_value(&self.#ident)).then(|| #krate::Encode::encode(&self.#ident)),
            }
        });
    }

    let decode_impl = (!no_decode).then(|| {
        quote! {
            impl #krate::Decode for #ty {
                fn decode(&mut self, node: &#node, cx: &mut #krate::Cx) -> #krate::Result<()> {
                    #krate::decode_struct(self, node, cx)
                }
            }
        }
    });
    let encode_impl = (!no_encode).then(|| {
        let empty = omitempty.then(|| {
            quote! {
                fn is_empty_value(&self) -> bool {
                    matches!(#krate::Encode::encode(self), #value::Object(members) if members.is_empty())
                }
            }
        });
        quote! {
            impl #krate::Encode for #ty {
                fn encode(&self) -> #value {
                    #krate::encode_struct(self)
                }
                #empty
            }
        }
    });

    Ok(quote! {
        impl #krate::Fields for #ty {
            #[allow(unused_variables)]
            fn collect_fields(out: &mut ::std::vec::Vec<#krate::FieldEntry>, depth: u16, prefix: &mut ::std::vec::Vec<u16>) {
                #(#collect)*
            }

            #[allow(unused_variables)]
            fn decode_field(&mut self, path: &[u16], node: &#node, cx: &mut #krate::Cx) -> #krate::Result<()> {
                match path[0] {
                    #(#decode_arms)*
                    _ => unreachable!("field index out of range"),
                }
            }

            #[allow(unused_variables)]
            fn encode_field(&self, path: &[u16]) -> ::std::option::Option<#value> {
                match path[0] {
                    #(#encode_arms)*
                    _ => None,
                }
            }

            fn field_table() -> &'static #krate::FieldTable {
                static TABLE: ::std::sync::OnceLock<#krate::FieldTable> = ::std::sync::OnceLock::new();
                TABLE.get_or_init(#krate::FieldTable::build::<Self>)
            }
        }

        impl #krate::References for #ty {
            #[allow(unused_variables)]
            fn references(&self, out: &mut ::std::vec::Vec<#krate::Reference>) {
                #(#walks)*
            }
        }

        #decode_impl
        #encode_impl
    })
}

fn reference_kind(kind: &LitStr) -> syn::Result<syn::Ident> {
    let name = match kind.value().as_str() {
        "inbound" => "Inbound",
        "outbound" => "Outbound",
        "dns_server" => "DnsServer",
        "rule_set" => "RuleSet",
        "network_namespace" => "NetworkNamespace",
        "http_client" => "HttpClient",
        _ => return Err(syn::Error::new_spanned(kind, "unknown reference kind")),
    };
    Ok(syn::Ident::new(name, kind.span()))
}
