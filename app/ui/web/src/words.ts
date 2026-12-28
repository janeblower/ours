import { T } from "./i18n.ts";
// One word for one thing. Keys of the YAML are not translated: `rank: delay` is explained as «по задержке».
/** The two numbers of a rule: its place in the YAML and its place in the router's list, which traces and events name. */
export const placeText = (own: number | null | undefined, index: number | string): string =>
  own === undefined
    ? T`№ ${index} в трассе`
    : own === null
      ? T`из dns.listen · № ${index} в трассе`
      : own === +index
        ? T`№ ${own} в YAML и в трассе`
        : T`№ ${own} в YAML · ${index} в трассе`;
export const RANKS: Record<string, string> = {
  manual: T("вручную"),
  delay: T("по задержке"),
  order: T("по порядку"),
  stable: T("по стабильности"),
};
