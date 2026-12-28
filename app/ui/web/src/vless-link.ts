import { T } from "./i18n.ts";
import type { JsonObject } from "./types.ts";

const ID = /^[0-9a-z]{8}(-[0-9a-z]{4}){3}-[0-9a-z]{12}$/i;
/** Reads a `vless://` link: `{ name, block, about }`, where `block` is the outbound as the YAML writes it.
 *  What the link lacks or this form cannot write is an Error with the words for the field. */
export function readVless(link: string): { name: string; about: string; block: { vless: JsonObject } } {
  const text = link.trim();
  const scheme = /^([a-z][\w+.-]*):\/\//i.exec(text)?.[1].toLowerCase();
  if (!text) {
    throw Error(T("Вставьте ссылку."));
  }
  if (/\s/.test(text)) {
    throw Error(T("В ссылке есть пробел или перевод строки: вставьте одну ссылку целиком."));
  }
  if (!scheme) {
    throw Error(T("Это не ссылка: она начинается с vless://"));
  }
  if (scheme !== "vless") {
    throw Error(T`Это ссылка ${scheme}://, а нужна vless://. Другие серверы добавляются в YAML.`);
  }
  let url: URL, name: string;
  try {
    url = new URL(text);
  } catch {
    throw Error(T("Адрес или порт в ссылке записан с ошибкой."));
  }
  try {
    name = decodeURIComponent(url.hash.slice(1));
  } catch {
    name = url.hash.slice(1);
  }
  const q = url.searchParams,
    id = url.username,
    security = q.get("security") || "none",
    type = q.get("type") || "tcp";
  if (!id) {
    throw Error(T("В ссылке нет UUID: он стоит перед знаком @."));
  }
  if (!ID.test(id)) {
    throw Error(T`UUID в ссылке неполный: ${id}`);
  }
  if (!url.hostname) {
    throw Error(T("В ссылке нет адреса сервера."));
  }
  if (!+url.port) {
    throw Error(T("В ссылке нет порта: после адреса нужно, например, :443."));
  }
  if (!["none", "tls", "reality"].includes(security)) {
    throw Error(T`Защита «${security}» этой форме не знакома: опишите сервер в YAML.`);
  }
  if (security === "reality" && !q.get("pbk")) {
    throw Error(T("В ссылке нет pbk — открытого ключа REALITY. Скопируйте ссылку целиком."));
  }
  const transports: JsonObject = {
    tcp: null,
    raw: null,
    ws: { ws: { path: q.get("path") || "/", ...(q.get("host") ? { headers: { Host: q.get("host") } } : null) } },
    grpc: { grpc: { service_name: q.get("serviceName") || "" } },
  };
  const transport = Object.hasOwn(transports, type) ? transports[type] : undefined;
  if (transport === undefined) {
    throw Error(T`Транспорт «${type}» этой форме не знаком: опишите сервер в YAML.`);
  }
  const sni = q.get("sni") || url.hostname,
    alpn = q.get("alpn")?.split(",").filter(Boolean),
    print = q.get("fp") || (security === "reality" ? "chrome" : "");
  return {
    name: name
      .replaceAll(/[*?[\]{}/]+/g, " ")
      .replaceAll(/\s+/g, " ")
      .trim()
      .slice(0, 64),
    about: [
      `${url.hostname}:${url.port}`,
      security === "none" ? T("без шифрования") : security.toUpperCase(),
      transport && type,
      security !== "none" && sni,
    ]
      .filter(Boolean)
      .join(" · "),
    block: {
      vless: {
        server: `${url.hostname}:${url.port}`,
        uuid: id,
        ...(q.get("flow") && !transport ? { flow: q.get("flow") } : null),
        ...(q.get("encryption") && q.get("encryption") !== "none" ? { encryption: q.get("encryption") } : null),
        ...(security === "none"
          ? null
          : {
              tls: {
                sni,
                ...(alpn?.length ? { alpn } : null),
                ...(print ? { utls: { fingerprint: print } } : null),
                ...(security === "reality"
                  ? { reality: { public_key: q.get("pbk"), ...(q.get("sid") ? { short_id: q.get("sid") } : null) } }
                  : null),
              },
            }),
        ...(transport ? { transport } : null),
      },
    },
  };
}
