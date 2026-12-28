// English for the shared parts and for the texts the base gave the sections.
export default {
  Б: "B",
  КиБ: "KiB",
  МиБ: "MiB",
  ГиБ: "GiB",
  ТиБ: "TiB",
  "/с": "/s",
  мс: "ms",
  "{} мин {} с": "{} min {} s",
  "{} ч {} мин": "{} h {} min",
  "{} д {} ч": "{} d {} h",
  "{} мин назад": "{} min ago",
  "{} ч назад": "{} h ago",
  "{} дн назад": "{} d ago",
  "{} назад": "{} ago",
  вручную: "by hand",
  "по задержке": "by delay",
  "по порядку": "in order",
  "по стабильности": "by stability",
  Пояснение: "Explanation",
  Отмена: "Cancel",
  Отменить: "Undo",
  Да: "Yes",
  Открыть: "Open",
  "Вставить пример в YAML": "Put an example in the YAML",
  "Скопируйте текст": "Copy the text",
  "Браузер не дал доступ к буферу обмена: выделенный текст можно скопировать клавишами.":
    "The browser gave no access to the clipboard: copy the selected text with the keyboard.",
  "Ответ сервера": "What the server said",
  "Новых: {}": "{} new",
  Подключён: "Connected",
  "Время данных на странице": "Time of the data on the page",
  "Закрыть сообщение": "Close the message",
  Справка: "Help",
  "файл на диске с ошибкой": "the file on disk has an error",
  "не записано в файл": "not written to the file",
  "Не записано в файл: он уже отличался от работающей версии.": "Not written to the file: it already differed from the running version.",
  "Не записано в файл: config.yaml изменён на диске. Правка действует до перезапуска.":
    "Not written to the file: config.yaml was changed on disk. The change lasts until a restart.",
  "Не записано: нет прав на запись в $1. Правка действует до перезапуска.":
    "Not written: no permission to write $1. The change lasts until a restart.",
  "Не записано: файла $1 нет на диске. Правка действует до перезапуска.":
    "Not written: there is no file $1 on disk. The change lasts until a restart.",
  "Файла $1 нет на диске. Скачайте активную версию и положите её туда.":
    "There is no file $1 on disk. Download the running version and put it there.",
  "Конфиг пуст.": "The config is empty.",
  "«$1» не открыл $2: для порта ниже 1024 процессу нужны права. Возьмите порт выше или запустите ours с CAP_NET_BIND_SERVICE.":
    "“$1” could not open $2: a port below 1024 takes permission. Take a higher port or run ours with CAP_NET_BIND_SERVICE.",
  "«$1» не открыл $2: адрес занят другим процессом или входом. Возьмите другой порт.":
    "“$1” could not open $2: another process or inbound has the address. Take another port.",
  "Сервер не знает своего внешнего адреса: впишите домен или IP.": "The server does not know its public address: enter a domain or an IP.",
  "Клиенты «$1» записаны в YAML одной строкой: перепишите их списком, по одному на строку.":
    "The clients of “$1” are written on one line of the YAML: rewrite them as a list, one per line.",
  "В подписке нет ни одного сервера. Работает прежняя версия, загрузка повторится сама.":
    "The subscription lists no server. The previous version is in use; the download will be retried.",
  "Имени $1 не существует. Работает прежняя версия, загрузка повторится сама.":
    "There is no name $1. The previous version is in use; the download will be retried.",
  "Сервер не принимает соединения. Работает прежняя версия, загрузка повторится сама.":
    "The server takes no connections. The previous version is in use; the download will be retried.",
  "Не удалось установить защищённое соединение (TLS). Работает прежняя версия, загрузка повторится сама.":
    "A secure connection (TLS) could not be made. The previous version is in use; the download will be retried.",
  "Не записано в файл, правка действует до перезапуска: $1.": "Not written to the file, the change lasts until a restart: $1.",
  "Выйти?": "Sign out?",
  "Черновик не применён и пропадёт.": "The draft is not applied and will be lost.",
  "Забыть вход в этой вкладке": "Forget the sign-in in this tab",
  "Панель переехала": "The dashboard has moved",
  "Адрес изменён в конфиге. Процесс работает; откройте панель по новому адресу:":
    "The address was changed in the config. The process is running; open the dashboard at the new address:",
  "Войдите как пользователь из": "Sign in as a user of",
  Пароль: "Password",
  "Имя или пароль не подошли.": "Wrong name or password.",
  "с ролью": "with the role",
  "Токен из ссылки не подошёл, вы остались в панели": "The token of the link was refused; you are still signed in",
  "Нужен вход": "Sign-in needed",
  "Вход изменился: войдите по имени.": "The sign-in has changed: sign in by name.",
  "У этого пользователя только роль metrics: панель ему закрыта.": "This user has only the role metrics: the dashboard is closed to them.",
  "Конфиг успел измениться, страница уже показывает новый. Черновик цел: нажмите «Показать изменения» ещё раз.":
    "The config has changed meanwhile and the page already shows the new one. The draft is intact: press “Show changes” again.",
  "Список клиентов успел измениться, а у «$1» нет имени: под этим номером может быть уже другой. Проверьте список и повторите.":
    "The list of clients has changed meanwhile, and “$1” has no name: another one may have this number now. Check the list and try again.",
  "Файл config.yaml изменён на диске, поэтому не перезаписан. Скачайте активную версию или перечитайте файл: ваша правка останется в черновике.":
    "config.yaml was changed on disk, so it was not overwritten. Download the running version or read the file again: your change stays in the draft.",
  "Перечитать файл": "Read the file again",
  "Нет прав на запись в $1. Дайте процессу права на файл или скачайте конфиг и положите его сами.":
    "No permission to write $1. Give the process access to the file, or download the config and put it there yourself.",
  "Сохранить некуда: конфиг собран из нескольких файлов или из stdin. Скачайте его.":
    "There is nowhere to save: the config came from several files or stdin. Download it.",
  "В группе нет выхода $1: её состав изменился.": "The group has no outbound $1: its members have changed.",
  "Клиент «$1» уже есть. Дайте другое имя.": "There is already a client “$1”. Give another name.",
  "Клиента «$1» уже нет: список обновлён.": "There is no client “$1” any more: the list is up to date.",
  "Введите имя.": "Enter a name.",
  "Имя длиннее 64 знаков.": "The name is longer than 64 characters.",
  "Адрес $1 частный: снаружи клиенты по нему не подключатся. Укажите адрес сервера.":
    "The address $1 is private: clients outside cannot reach it. Give the address of the server.",
  "Сервер списка ответил ошибкой $1. Работает прежняя версия, загрузка повторится сама.":
    "The server of the list answered with the error $1. The previous version is in use; the download will be retried.",
  "Сервер не ответил. Работает прежняя версия, загрузка повторится сама.":
    "The server did not answer. The previous version is in use; the download will be retried.",
  "Это не домен: $1.": "Not a domain: $1.",
  "параметры соединения не действуют на отказ. Разделите правила: поставьте между ними «do: sniff».":
    "connection options have no effect on a block. Separate the rules: put “do: sniff” between them.",
  "нужен хеш argon2id: его печатает команда ours generate password-hash.":
    "an argon2id hash is needed: the command ours generate password-hash prints it.",
  "Черновик восстановлен": "The draft is back",
  "Черновик восстановлен. Активная версия с тех пор изменилась: сравните их перед применением.":
    "The draft is back. The active version has changed since: compare them before applying.",
  "Отменить правку?": "Undo the edit?",
  "После последней правки черновик меняли вручную. Отмена вернёт текст до правки, ручные изменения пропадут.":
    "The draft was edited by hand after the last change. Undo restores the text before that change, and the manual edits are lost.",
  "Черновик сброшен к активной версии": "The draft was reset to the active version",
  "Панель на новом адресе": "The dashboard is at a new address",
  "Работает версия из файла; ваша правка — в черновике": "The version from the file is running; your change is in the draft",
  "Работает версия из файла": "The version from the file is running",
  "Загружается конфиг…": "Loading the config…",
  "Процесс загрузил файл; ваша несохранённая версия — в черновике.": "The process loaded the file; your unsaved version is in the draft.",
  "Процесс перезапущен и загрузил файл. Черновик цел; сравните его с новой версией перед применением.":
    "The process restarted and loaded the file. The draft is intact; compare it with the new version before applying.",
  Применено: "Applied",
  "Не применено: ответа не было, на сервере всё по-прежнему": "Not applied: there was no answer, nothing has changed on the server",
  "Ответ задерживается": "The answer is late",
  "Ответ не успел прийти за {} с": "The answer did not come within {} s",
  "Ответа нет {} с, действие могло выполниться": "No answer for {} s; the action may have been done",
  "Сохранено, прежний файл — {}": "Saved; the previous file is {}",
  "Проверяется…": "Checking…",
  "Применяется…": "Applying…",
  "Обновляется…": "Updating…",
  "Открывается…": "Opening…",
  "Сохраняется…": "Saving…",
  "Добавляется…": "Adding…",
  "Удаляется…": "Removing…",
  "Закрывается…": "Closing…",
  "Возвращается…": "Restoring…",
  "Останавливается…": "Stopping…",
  "Запускается…": "Starting…",
  "Очищается…": "Clearing…",
  Очистить: "Clear",
  "соединение закрыто": "connection closed",
  "соединения закрыто": "connections closed",
  "соединений закрыто": "connections closed",
  запись: "entry",
  записи: "entries",
  записей: "entries",
  "каждые {} дн": "every {} d",
  "каждые {} ч": "every {} h",
  "каждые {} мин": "every {} min",
  "вход {}": "inbound {}",
  "пользователь {}": "user {}",
  "Клиент выбирается по источнику (адрес или сеть), входу и пользователю; первый подходящий.":
    "A client is chosen by source (address or network), inbound and user; the first that fits.",
  "Adblock не даёт устройствам открывать рекламные и следящие домены. Сейчас он не настроен.":
    "Adblock keeps devices from opening advertising and tracking domains. It is not set up now.",
  "Добавить adblock в YAML": "Add adblock to the YAML",
  "Правка действует, но не записана в файл: перезапуск её отменит.":
    "The change is in effect but not written to the file: a restart undoes it.",
  "Связи нет. Данные появятся сами, когда она вернётся.": "No connection. The data appears by itself when it is back.",
  "Вход для домашней сети": "Inbound for the home network",
  Правило: "Rule",
  "Пример вставлен в черновик: поправьте его и нажмите «Показать изменения»":
    "The example is in the draft: edit it and press “Show changes”",
  "Здесь будут люди и устройства, которым вы дали доступ. Для этого нужен вход для клиентов: VLESS, Hysteria2, TUIC или WireGuard.":
    "People and devices you gave access to will be here. That takes an inbound for clients: VLESS, Hysteria2, TUIC or WireGuard.",
  "Добавить вход для клиентов": "Add an inbound for clients",
  "Вернуть предыдущую версию?": "Restore the previous version?",
  "Процесс вернётся к предыдущей версии. Некоторые соединения могут закрыться.":
    "The process goes back to the previous version. Some connections may close.",
  Вернуть: "Restore",
  "Соединение закрыто": "Connection closed",
  "Добавить вход": "Add an inbound",
  "Группа собирает несколько выходов и сама выбирает рабочий или самый быстрый. Пока групп нет, соединения идут в один выход.":
    "A group gathers several outbounds and picks the working or the fastest one by itself. Without groups connections go to one outbound.",
  "Добавить группу в YAML": "Add a group to the YAML",
  "Группа {} проверена": "Group {} checked",
  "Открыть в YAML": "Open in YAML",
  Обновить: "Update",
  "Обновить все": "Update all",
  "Здесь видно, всё ли работает: соединения, скорость, группы выходов, туннели и подписки.":
    "This shows whether everything works: connections, speed, outbound groups, tunnels and subscriptions.",
  "«Проверка маршрута» отвечает, каким правилом и в какой выход пойдёт соединение. Настоящих запросов она не делает.":
    "“Route check” tells which rule and which outbound a connection would take. It makes no real requests.",
  "В группе «вручную» выход выбираете вы, «по задержке» — берётся самый быстрый, «по порядку» — первый рабочий из списка.":
    "In a “by hand” group you pick the outbound, “by delay” takes the fastest one, “in order” takes the first that works.",
  "Правки копятся в черновике и ничего не меняют, пока вы их не примените.":
    "Edits gather in the draft and change nothing until you apply them.",
  "«Показать изменения» проверяет черновик и говорит, какие соединения закроются. «Применить» меняет активную версию в работающем процессе. «Сохранить в файл» пишет её в config.yaml, иначе после перезапуска вернётся версия из файла.":
    "“Show changes” checks the draft and tells which connections will close. “Apply” changes the active version in the running process. “Save to file” writes it to config.yaml; otherwise a restart brings back the version of the file.",
  "«Вернуть предыдущую» отменяет последнее применение.": "“Restore previous” takes the last apply back.",
  "Каждая строка — одно соединение: куда, через какой выход, сколько передано.":
    "Every row is one connection: where to, through which outbound, how much was sent.",
  "Нажмите на строку, чтобы увидеть, какие правила проверялись и какое сработало.":
    "Press a row to see which rules were checked and which one matched.",
  "История ограничена: старые завершённые соединения вытесняются новыми.":
    "The history is limited: new connections push the old finished ones out.",
  "Adblock отвечает на DNS-запросы к рекламным доменам пустым адресом. Работает для устройств, которые спрашивают DNS у ours.":
    "Adblock answers DNS queries for advertising domains with an empty address. It works for devices that ask ours for DNS.",
  "Белые списки и правила @@ разрешают домен, даже если он в чёрном списке.":
    "Allow lists and @@ rules let a domain through even when a block list has it.",
  "Остановка и пауза фильтра не трогают DNS и соединения.": "Stopping or pausing the filter leaves DNS and connections alone.",
  "Последние записи журнала процесса, новые сверху. Подробность задаёт log.level.":
    "The last records of the process log, newest first. log.level sets how detailed it is.",
  "Число в квадратных скобках — номер соединения: нажмите, чтобы открыть его.":
    "The number in brackets is a connection: press it to open it.",
  "Люди и устройства, которые подключаются к вашим входам: vless, hysteria2, tuic и WireGuard.":
    "People and devices that connect to your inbounds: vless, hysteria2, tuic and WireGuard.",
  "Ссылка или QR-код переносят настройки в приложение клиента. Ключ WireGuard показывается один раз.":
    "A link or a QR code carries the settings to the client app. A WireGuard key is shown once.",
  "Подробнее — в документации": "More in the documentation",
  "Там же нажмите «Оставить»: без этого через минуту вернётся прежняя версия, и панель снова откроется здесь.":
    "Press “Keep” there: without it the previous version returns in a minute and the dashboard is back here.",
  "Вход закончился: войдите снова.": "The session is over: sign in again.",
  "Файл $1 нельзя записать: клиентов этого входа нельзя менять из панели.":
    "The file $1 cannot be written: the clients of this inbound cannot be changed here.",
  "В имени есть управляющие знаки.": "The name has control characters.",
  "$1 в конфиге читается как переменная. Дайте другое имя.": "The configuration reads $1 as a variable. Give another name.",
  "Клиентов с именем «$1» несколько: поправьте YAML.": "Several clients are named “$1”: edit the YAML.",
  "Нужен домен или IP-адрес сервера.": "A domain or an IP address of the server is needed.",
  "$1 — не IP-адрес.": "$1 is not an IP address.",
  "Порт $2 уже занят входом «$3»: возьмите для «$1» другой.": "Port $2 is already used by the inbound “$3”: take another for “$1”.",
  "$1 — не «адрес:порт»; порт — число от 1 до 65535.": "$1 is not “address:port”; a port is a number from 1 to 65535.",
  "панель слушает только локальный адрес. Оставьте 127.0.0.1 и заходите через ssh -L.":
    "the dashboard listens on a local address only. Keep 127.0.0.1 and connect through ssh -L.",
  Сохранено: "Saved",
  "№ {} в трассе": "No. {} in the trace",
};
