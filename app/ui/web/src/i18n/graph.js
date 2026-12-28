// English for the texts of this section: 'Русский текст': 'English text'.
export default {
  "В имени нельзя ставить * ? [ ] { } и /": "A name cannot have * ? [ ] { } or /",
  "Это все адреса сразу, и внешний тоже. Укажите адрес роутера в домашней сети, например 10.0.0.1.":
    "That is every address at once, the public one too. Enter the address of the router in the home network, for example 10.0.0.1.",
  "Порт — число от 1 до 65535.": "A port is a number from 1 to 65535.",
  "Адрес этого роутера в домашней сети": "Address of this router in the home network",
  "Нужен IP-адрес, например 10.0.0.1.": "An IP address is needed, for example 10.0.0.1.",
  "Вход для клиентов: VLESS + REALITY": "Inbound for clients: VLESS + REALITY",
  "Вход для клиентов (VLESS + REALITY)": "Inbound for clients (VLESS + REALITY)",
  "Для телефонов и компьютеров вне дома. Своего домена и сертификата не нужно. Ключи и UUID создаст сервер.":
    "For phones and computers away from home. No domain or certificate of your own is needed. The server makes the keys and the UUID.",
  Порт: "Port",
  "Сайт, под который маскируется сервер": "Site the server passes itself off as",
  "Чужой сайт с TLS 1.3, который открывается с этого сервера.": "Someone else’s site with TLS 1.3 that opens from this server.",
  "Нужен домен, например www.example.com.": "A domain is needed, for example www.example.com.",
  "Имя первого клиента": "Name of the first client",
  "Вход для домашней сети": "Inbound for the home network",
  "Прокси HTTP и SOCKS5 на одном порту, без пароля. Указывайте адрес домашней сети, а не внешний.":
    "An HTTP and SOCKS5 proxy on one port, without a password. Use the address of the home network, not the public one.",
  "Сервер по ссылке vless://": "Server from a vless:// link",
  "Ссылку даёт владелец сервера или его панель. Она разбирается здесь и никуда не отправляется.":
    "The owner of the server or their panel gives the link. It is read here and sent nowhere.",
  Ссылка: "Link",
  "Группа с автовыбором": "Group that chooses by itself",
  "Сама выбирает из серверов тот, который отвечает быстрее, и меняет его, когда он упал.":
    "Picks the server that answers fastest and changes it when it goes down.",
  Серверы: "Servers",
  "Выберите хотя бы два сервера.": "Choose at least two servers.",
  "Адрес для проверки задержки": "Address to measure the delay with",
  "Нужен адрес, который начинается с http:// или https://": "An address starting with http:// or https:// is needed",
  "Правило: сайт → выход": "Rule: site → outbound",
  "Правило встанет первым и сработает раньше остальных. Место меняется в графе.":
    "The rule goes first and is tried before the others. Its place can be changed in the graph.",
  Сайты: "Sites",
  "Через пробел, запятую или с новой строки. Поддомены входят.": "Separated by a space, a comma or a new line. Subdomains are included.",
  "Введите хотя бы один сайт.": "Enter at least one site.",
  Куда: "Where to",
  "Выберите выход.": "Choose an outbound.",
  "Правило — в черновике. Новые соединения пойдут по нему после «Применить».":
    "The rule is in the draft. New connections follow it after “Apply”.",
  "Блокировка рекламы": "Ad blocking",
  "Фильтрует запросы DNS по списку, как AdGuard Home. Работает для устройств, у которых этот роутер указан как DNS.":
    "Filters DNS queries by a list, as AdGuard Home does. Works for devices that use this router as their DNS.",
  "Адрес списка": "Address of the list",
  "Список в формате AdGuard или hosts. Обновляется раз в 12 часов.": "A list in the AdGuard or hosts format. Updated every 12 hours.",
  "Секции dns в конфиге нет, она появится вместе со списком. По этому адресу роутер будет отвечать на DNS.":
    "The config has no dns section: it is added with the list. The router will answer DNS at this address.",
  "Обычный DNS-сервер": "Regular DNS server",
  "Нужен IP-адрес, например 192.0.2.53.": "An IP address is needed, for example 192.0.2.53.",
  Дублировать: "Duplicate",
  "Копия попадёт в черновик. Ключи, пароли и пользователи копируются как есть.":
    "The copy goes to the draft. Keys, passwords and users are copied as they are.",
  "Порт: у копии он свой": "Port: the copy needs its own",
  "Копия правила — в черновике, сразу за ним. Измените её: пока правила одинаковы, до второго дело не доходит.":
    "A copy of the rule is in the draft, right after it. Change it: while the two are the same, the second is never reached.",
  "Добавить в черновик": "Add to the draft",
  "Сначала исправьте черновик.": "Fix the draft first.",
  "Выберите…": "Choose…",
  Группы: "Groups",
  "Для автовыбора нужны хотя бы два сервера.": "At least two servers are needed to choose from.",
  "Добавить сервер": "Add a server",
  "Найти сервер": "Find a server",
  "Имя «{}» уже занято.": "The name “{}” is taken.",
  "Порт {} уже занят: {}.": "Port {} is taken: {}.",
  "Вход «{}» с готовыми ключами — в черновике. После «Применить» ссылка для клиента «{}» будет в разделе «Клиенты».":
    "Inbound “{}” with its keys is in the draft. After “Apply” the link for the client “{}” will be in “Clients”.",
  "Вход «{}» — в черновике. После «Применить» укажите на устройствах прокси {}.":
    "Inbound “{}” is in the draft. After “Apply” set the proxy {} on your devices.",
  "Сервер «{}» — в черновике. Трафик пойдёт через него, когда его выберет правило или группа.":
    "Server “{}” is in the draft. Traffic goes through it once a rule or a group chooses it.",
  "Группа «{}» — в черновике. Чтобы трафик шёл через неё, укажите её в правиле.":
    "Group “{}” is in the draft. Name it in a rule to send traffic through it.",
  "Это не домен: {}. Адреса и другие условия пишутся в YAML.": "Not a domain: {}. Addresses and other conditions are written in the YAML.",
  "Список «{}» — в черновике. После «Применить» он загрузится, счётчики — в разделе Adblock.":
    "List “{}” is in the draft. It is downloaded after “Apply”; its counters are in Adblock.",
  "Копия «{}» — в черновике.": "The copy “{}” is in the draft.",
  "Группы: сплошная стрелка — выбранный участник, пунктир — кандидаты. Точки — цепочка detour: выход соединяется с сервером через другой выход.":
    "Groups: a solid arrow is the chosen member, dashes are candidates. Dots are a detour chain: the outbound reaches its server through another one.",
  "Номер правила — его место в YAML. Строки «из dns.listen» программа добавляет сама: в файле их нет, переставить их нельзя.":
    "The number of a rule is its place in the YAML. The rows “from dns.listen” are added by the program: they are not in the file and cannot be moved.",
  "Колесо и два пальца на тачпаде сдвигают граф, Ctrl+колесо и щипок меняют масштаб. Тянуть можно за фон и за карточки, стрелки сдвигают поле в фокусе. Порядок правил меняется перетаскиванием номера или кнопками «Выше» и «Ниже» в карточке правила.":
    "The wheel and two fingers on a touchpad move the graph; Ctrl+wheel and a pinch zoom it. Drag it by the background or by the cards; the arrow keys move the field in focus. Reorder rules by dragging their number or with “Up” and “Down” in the card of a rule.",
  "{} из {}": "{} of {}",
  "Ничего не найдено": "Nothing found",
  "Поиск по графу": "Search the graph",
  "Имя, домен, адрес": "Name, domain, address",
  "/ — перейти сюда, Enter — следующее, Shift+Enter — предыдущее, Esc — очистить":
    "/ — come here, Enter — next, Shift+Enter — previous, Esc — clear",
  "Предыдущее совпадение": "Previous match",
  "Следующее совпадение": "Next match",
  "Правил нет: всё идёт в один выход. Добавьте сервер и правило, какие сайты через него открывать.":
    "There are no rules: everything goes to one outbound. Add a server and a rule for the sites to open through it.",
  "Конфиг пуст. Начните со входа, к которому подключаются устройства.":
    "The config is empty. Start with an inbound for devices to connect to.",
  "Добавить правило": "Add a rule",
  "Карточка объекта": "Object card",
  "Показать граф целиком": "Show the whole graph",
  "Изменений нет": "No changes",
  "Этот объект в черновике изменился или пропал, пока вы правили. Текст формы цел: скопируйте его и откройте объект заново.":
    "This object changed in the draft or is gone since you began. The text of the form is kept: copy it and open the object again.",
  " · нужен: ": " · needed by: ",
  "нужен: ": "needed by: ",
  "Скопировать ссылку": "Copy link",
  "Сервер из подписки: в YAML его нет, состав меняется при обновлении.":
    "A subscription server: it is not in the YAML and changes with updates.",
  "Сервер из подписки: в YAML его нет.": "A subscription server: it is not in the YAML.",
  "У этого объекта нет своего места в YAML.": "This object has no place of its own in the YAML.",
  "клиенты WireGuard": "WireGuard clients",
  "из dns.listen": "from dns.listen",
  "выходы без правил": "outbounds without rules",
  "задержка не измерялась": "delay not measured",
  "не отвечает": "no answer",
  соединение: "connection",
  соединения: "connections",
  соединений: "connections",
  Показать: "Show",
  "Ссылка на объект скопирована": "Link to the object copied",
  "Отбросить правку объекта?": "Discard the edit of the object?",
  Отбросить: "Discard",
  "Вернуться к форме": "Back to the form",
  "Текст в форме «{}» изменён и не перенесён в черновик. Он пропадёт.":
    "The text in the form “{}” was changed and is not in the draft. It will be lost.",
  "Порядок правил остался прежним. {}": "The order of the rules is as before. {}",
  "К черновику": "To the draft",
  "из dns.listen · № {} в трассе": "from dns.listen · no. {} in traces",
  "№ {} в YAML и в трассе": "no. {} in the YAML and in traces",
  "№ {} в YAML · {} в трассе": "no. {} in the YAML · {} in traces",
  " + {} из dns.listen": " + {} from dns.listen",
  "подписка {}": "subscription {}",
  "список {}": "list {}",
  "Вставьте ссылку.": "Paste a link.",
  "В ссылке есть пробел или перевод строки: вставьте одну ссылку целиком.": "The link has a space or a line break: paste one whole link.",
  "Это не ссылка: она начинается с vless://": "Not a link: it starts with vless://",
  "Это ссылка {}://, а нужна vless://. Другие серверы добавляются в YAML.":
    "This is a {}:// link; a vless:// one is needed. Other servers are added in the YAML.",
  "Адрес или порт в ссылке записан с ошибкой.": "The address or the port in the link is malformed.",
  "В ссылке нет UUID: он стоит перед знаком @.": "The link has no UUID: it stands before the @ sign.",
  "UUID в ссылке неполный: {}": "The UUID in the link is incomplete: {}",
  "В ссылке нет адреса сервера.": "The link has no server address.",
  "В ссылке нет порта: после адреса нужно, например, :443.": "The link has no port: the address needs, for example, :443 after it.",
  "В ссылке нет pbk — открытого ключа REALITY. Скопируйте ссылку целиком.":
    "The link has no pbk, the REALITY public key. Copy the whole link.",
  "Защита «{}» этой форме не знакома: опишите сервер в YAML.":
    "This form does not know the security “{}”: describe the server in the YAML.",
  "Транспорт «{}» этой форме не знаком: опишите сервер в YAML.":
    "This form does not know the transport “{}”: describe the server in the YAML.",
  "без шифрования": "no encryption",
};
