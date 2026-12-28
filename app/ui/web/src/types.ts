import type { JSX } from "@solidjs/web";

export type JsonValue = string | number | boolean | null | Array<JsonValue> | { [key: string]: JsonValue | undefined };
export type JsonObject = { [key: string]: JsonValue | undefined };

export type View = "overview" | "config" | "connections" | "adblock" | "events" | "clients";
export type Theme = "system" | "light" | "dark";
export type Lang = "ru" | "en";
/** A value of the YAML that may be written alone or as a list. */
export type OneOrMany<T> = T | Array<T>;

/** What a handler gives back when nobody looks at it. */
export type Done = void | Promise<void>;
export type Button = { label: string; run: () => Done };
/** What the page knows of a failure besides its text. */
export type Flags = {
  /** The place that failed shows it itself. */
  shown?: boolean;
  /** Nothing went wrong: the page left before the answer came. */
  switched?: boolean;
  /** Whether it was done is not known. */
  neutral?: boolean;
  slow?: boolean;
  signin?: boolean;
  conflict?: boolean;
  lost?: boolean;
  own?: boolean;
  kind?: "warn";
  raw?: string;
  detail?: string;
  line?: number;
  column?: number;
  actions?: Array<Button>;
};
export type Problem = Error & Flags;
export type Message = Flags & { message: string };

// The configuration as the modules decoded it.
export type Rule = {
  action?: string;
  outbound?: string;
  server?: string;
  method?: string;
  sniffer?: string;
  rcode?: string;
  type?: string;
  mode?: string;
  invert?: boolean;
  rules?: Array<Rule>;
  rule_set?: OneOrMany<string>;
  [key: string]: JsonValue | undefined;
};
export type Rank = string | { manual?: { default?: string } | null; [key: string]: JsonValue | undefined };
export type Entity = {
  tag: string;
  type: string;
  detour?: string;
  download_detour?: string;
  listen?: string;
  listen_port?: number;
  network?: OneOrMany<string>;
  server?: string;
  server_port?: number;
  members?: Array<string>;
  rank?: Rank;
  [key: string]: JsonValue | undefined;
};
export type DnsServer = {
  tag?: string;
  type?: string;
  server?: string;
  address?: string;
  inet4_range?: string;
  inet6_range?: string;
  dial?: { detour?: string; domain_resolver?: string | { server?: string } };
  [key: string]: JsonValue | undefined;
};
export type RawEntity = { type: string; dial?: { detour?: string }; [block: string]: JsonValue | undefined };
export type RawList = { enabled?: boolean; via?: string };
export type AdblockClient = { match?: { source?: OneOrMany<string> }; lists?: OneOrMany<string> };
export type AdblockSection = {
  rules?: OneOrMany<string>;
  lists?: Record<string, RawList>;
  allow_lists?: Record<string, RawList>;
  clients?: Record<string, AdblockClient>;
};
export type RouteSection = { final?: string };
export type DnsSection = { final?: string; servers?: Array<DnsServer>; rules?: Array<Rule> };
export type RawConfig = {
  inbounds?: Record<string, RawEntity>;
  outbounds?: Record<string, RawEntity>;
  endpoints?: Record<string, RawEntity>;
  rule_sets?: Record<string, RawEntity>;
  sections?: {
    "route.rules"?: Array<Rule>;
    route?: RouteSection;
    dns?: DnsSection;
    admin?: { listen?: string };
    adblock?: AdblockSection;
    subscriptions?: Record<string, { remote?: { via?: string } }>;
  };
};
export type ConfigView = {
  inbounds: Array<Entity>;
  outbounds: Array<Entity>;
  endpoints: Array<Entity>;
  dns?: DnsSection;
  route?: RouteSection & { rules: Array<Rule>; rule_set: Array<Entity> };
  admin?: { listen?: string };
  adblock?: AdblockSection;
  subscriptions?: Record<string, { remote?: { via?: string } }>;
};

// Answers of the Admin API, as docs/usage/admin-api.json describes them.
export type ConfigObject = { path: string; text: string };
export type Objects = Record<string, ConfigObject>;
export type Component = {
  id: string;
  kind:
    | "cache"
    | "certificate"
    | "dns"
    | "dns-server"
    | "http-client"
    | "inbound"
    | "log"
    | "network-namespace"
    | "ntp"
    | "outbound"
    | "route"
    | "rule-set";
  tag: string;
  subscription?: string | null;
  dependencies: Array<string>;
  unresolved: Array<string>;
};
export type Group = {
  tag: string;
  kind: string;
  members: Array<string>;
  tcp: string;
  udp: string;
  chosen?: { tcp: Array<string>; udp: Array<string> };
  delays: Array<{ tag: string; ms: number | null }>;
  pending?: Array<string>;
  gone: string | null;
  probed_ms: number | null;
};
export type Rates = { up_rate?: number | null; down_rate?: number | null };
export type Peer = {
  public_key: string;
  name?: string;
  endpoint?: string | null;
  client?: boolean;
  handshake_ms: number | null;
  tx: number;
  rx: number;
  tx_rate?: number | null;
  rx_rate?: number | null;
};
export type OutboundStatus = {
  tag: string;
  kind: string;
  status: { peers?: Array<Peer>; mode?: string; interface?: string; mtu?: number };
};
export type AdblockSummary = {
  enabled: boolean;
  active: boolean;
  no_dns: boolean;
  stopped: boolean;
  paused_until: number | null;
  loaded: number;
  total: number;
};
export type FileError = { path: string; line: number | null; column: number | null; message: string };
export type Summary = { total_live: number; shown: number; omitted: number; up: number; down: number; errors: number };
/** The demo answers with a part of it. */
export type Status = {
  demo?: boolean;
  version?: string;
  revision: string;
  now_ms: number;
  modules?: Array<string>;
  can_rollback: boolean;
  can_save: boolean;
  saved: boolean;
  started_ms?: number;
  admin?: { mode: SignIn; listen: string };
  confirm?: { until_ms: number } | null;
  file_error?: FileError | null;
  adblock?: AdblockSummary | null;
  summary: Summary;
  groups: Array<Group>;
  outbounds: Array<OutboundStatus>;
};
export type SignIn = "users" | "token";
export type ConfigAnswer = { revision: string; source: string; config: RawConfig; objects: Objects; graph: Array<Component> };
export type Step = { index: number; rule: string; action: string; matched: boolean; why: string; yaml?: number | null };
export type Blame = {
  by?: "rule" | "adblock" | "server" | "site" | "dns" | "group";
  index?: number | null;
  rule?: string | number | null;
  address?: string | null;
  tag?: string;
  upstream?: string;
};
export type Connection = Rates & {
  id: string;
  inbound: string;
  user: string;
  network: string;
  source: string;
  destination: string;
  original: string;
  domain: string;
  protocol: string;
  resolved?: Array<string>;
  fake: string | null;
  reverse: string | null;
  chain: Array<string>;
  state: string;
  reason: string;
  closed: boolean;
  started_ms: number;
  elapsed_ms: number;
  up: number;
  down: number;
  trace?: Array<Step>;
  trace_truncated?: boolean;
  revision?: number;
  warning?: string | null;
  blame?: Blame | null;
  queries?: Array<string>;
  synthetic?: boolean;
};
export type ConnectionList = { connections: Array<Connection>; total_live: number; omitted: number };
export type LogEvent = { id: number; time_ms: number; level: string; message: string; yaml?: number | null };
export type Usage = { upload?: number; download?: number; total?: number; expire?: number };
export type Subscription = {
  name: string;
  source: "remote" | "file";
  location: string;
  servers: Array<string>;
  skipped: Array<{ name: string; reason: string }>;
  dropped: Array<{ name: string; reason: string }>;
  updating: boolean;
  last: { added: number; removed: number } | null;
  updated?: number;
  error?: string;
  userinfo?: Usage;
};
export type Snapshot = Omit<Status, "summary"> &
  Summary &
  Rates & {
    source: string;
    objects: Objects;
    graph: Array<Component>;
    config: ConfigView;
    /** The same configuration as the server gave it. */
    view: RawConfig;
    connections: Array<Connection>;
    events: Array<LogEvent>;
    subscriptions: Array<Subscription>;
    /** The lists that came at least once. */
    loaded: Record<string, boolean>;
  };
export type Model = { revision?: string; config: ConfigView; graph: Array<Component>; objects: Objects };

export type Person = { tag: string; name: string; type: string; sessions?: number };
export type SignInAt = { listen: string; users: Array<{ username: string; role: string; renewed: boolean }> };
export type AdminChange = { from: SignInAt; to: SignInAt };
export type PeopleChange = { added: Array<Person>; removed: Array<Person>; cut: Array<Person> };
export type PreviewAnswer = {
  graph: Array<Component>;
  config: RawConfig;
  objects: Objects;
  changes: Array<{ id: string; change: string; causes?: Array<string> }>;
  kept: number;
  impact: {
    closed: number;
    kept: number;
    moved: number;
    by?: Record<string, number>;
    examples: Array<{ id: string; action: string; why: string; destination: string }>;
  };
  people?: PeopleChange;
  admin: AdminChange | null;
};
export type Applied = { revision: string; closed: number; kept: number; confirm?: { until_ms: number } };
export type Path = Array<string | number>;
export type DraftStep = { op?: "set" | "append" | "remove"; path: string | Path; value?: unknown; index?: number; short?: string };
export type Place = { line: number; column: number };

export type AdblockVerdict = {
  result: string;
  rule?: string | null;
  list?: string | null;
  target?: string | null;
  reason?: string | null;
  who?: string | null;
  active?: boolean;
};
export type RouteAnswer = { decision: string; outbound: string; method: string; destination: string; trace: Array<Step> };
export type DnsAnswer = {
  name: string;
  type: string;
  rule: { index: number; text: string; action: string } | null;
  trace: Array<Step>;
  upstream: string | null;
  adblock: AdblockVerdict | null;
};
/** Bytes `[up, down]`. */
export type Moved = [number, number];
export type By = "client" | "outbound";
export type TrafficAnswer = {
  range: string;
  by: By;
  bucket: number;
  stored: boolean;
  names: Array<string>;
  series: Array<[number, Record<string, Moved>]>;
  today: Moved;
  month: Moved;
};

export type Client = {
  name: string;
  public_key?: string;
  addresses?: Array<string>;
  enabled: boolean;
  online: boolean;
  seen_ms: number | null;
  up: number;
  down: number;
  connections: number;
};
export type ClientEndpoint = {
  tag: string;
  type: string;
  config_file: string | null;
  /** Of a `config_file`: true, or why it cannot be written. */
  writable: boolean | string | null;
  dns?: string | null;
  clients: Array<Client>;
};
export type ClientLink = { tag: string; type: string; name: string; enabled: boolean; host: string; link: string; qr: string };
export type ClientAnswer = {
  warnings?: Array<string>;
  revision: string;
  saved?: boolean;
  sessions?: number;
  closed?: number;
  dns?: string | null;
  name?: string;
  host?: string | null;
  public_key?: string;
  has_key?: boolean;
  private_key?: string;
  formats?: Record<string, string>;
  unavailable?: Record<string, string>;
  links?: Array<ClientLink>;
  subscription?: string;
  text?: string;
  qr?: string;
};

export type ListWarning = { line?: number; problem: string | null; what: string | null };
type ListState = {
  name: string;
  enabled: boolean;
  loaded: boolean;
  rules: number;
  skipped: number;
  updated: number | null;
  error: string | null;
  updating: boolean;
  next_try: number | null;
  warnings: Array<ListWarning>;
};
export type FilterList = ListState & {
  kind: "block" | "allow";
  source: { path?: string; url?: string; update?: number; via?: string };
};
export type OwnRules = ListState & { kind: "rules"; source: Array<string> };
export type AdblockStatus = AdblockSummary & {
  configured: true;
  rules: number;
  bytes: number;
  block_response: string | { ip: OneOrMany<string> };
  blocked_ttl: number;
  check_answers: boolean;
  enforce_on_route: boolean;
  retention: number;
  stats_path: string | null;
  log_size: number;
  log_file: string | null;
  anonymize_client: boolean;
  lists: Array<FilterList | OwnRules>;
  clients: Array<{
    name: string;
    source: Array<string>;
    inbound: Array<string>;
    user: Array<string>;
    lists: Array<string> | null;
    enabled: boolean;
  }>;
};
export type AdblockStats = {
  total: number;
  blocked: number;
  allowed: number;
  cached: number;
  micros: number;
  bucket: number;
  /** `[start, all, blocked]`, Unix time in seconds. */
  series: Array<[number, number, number]>;
  top_queried: Array<[string, number]>;
  top_blocked: Array<[string, number]>;
  top_clients: Array<[string, number, number]>;
  lists: Array<[string, number]>;
  /** `[upstream, queries, microseconds, queries not checked]`. */
  upstreams: Array<[string, number, number, number]>;
};
export type LogEntry = AdblockVerdict & {
  id: number;
  time: number;
  client: string;
  name: string;
  qtype: string;
  upstream: string | null;
  micros: number;
  cached: boolean;
};
export type AdblockLog = { entries: Array<LogEntry>; matched: number; clients: Array<string> };

export type Children = { children?: JSX.Element };
/** What `class` takes. */
export type Classes = JSX.HTMLAttributes<HTMLElement>["class"];
export type Submit = SubmitEvent & { currentTarget: HTMLFormElement };
