[English](../../../architecture/testing/benchmarks.md) | Русский

# Бенчмарки: benchlab

Замеры и матрица совместимости ядер (**ours**, **sing-box**, **Xray-core**, **tachyon-core**;
`--mode perf` и `--mode compat`) живут в отдельном репозитории [`janeblower/benchlab`](https://github.com/janeblower/benchlab). Его клонируют
рядом с этим чекаутом (`../benchlab`): ours он собирает из `../ours` или из `OURS_REPO`. Стенд, кейсы
и параметры описаны в его `README.md`; в `local/` — точечные замеры вне матрицы (старт и RSS, CPU
на ГБ UDP, шлюз tproxy между namespaces).

Во время замеров не запускать сборки, Docker и другие нагрузки.

## Условия сопоставимого замера

Финальные release-бинарники с сохранёнными SHA, одинаковые опции и топология; стенд без
параллельной нагрузки; явный прогрев; проверка каждого payload; ≥3 чередующиеся пары,
медианы и разброс; CPU процесса отдельно от softirq хоста.
