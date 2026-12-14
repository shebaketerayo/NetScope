# NetScope — учебный анализатор сетевого трафика

Кейс 5 по дисциплине «Технологии индустриального программирования», группа ЭФБО-04-25.
Команда: Манишин Савелий Евгеньевич, Бараев Роман Олегович, Кулакова Ирина Дмитриевна.

Промежуточная версия 0.1: консольная программа C++17 разбирает заголовки Ethernet/IPv4,
считает пакеты и байты по протоколам и отдельно по IP отправителя/получателя, выводит
результат и сохраняет CSV. Сборка по умолчанию запускает воспроизводимую демонстрацию.
Захват и чтение PCAP через libpcap включаются отдельной опцией на Linux/macOS.

## Сборка и запуск

Нужны CMake **3.13+** для приведённого синтаксиса `-S/-B` и C++17-компилятор.
Сам CMakeLists.txt совместим с CMake 3.10+; для 3.10–3.12 используйте
`mkdir build`, `cd build`, `cmake ..`, `cmake --build .`.
Для `ctest --test-dir` нужен CMake 3.20+; в более ранних версиях запустите
`ctest --output-on-failure` из каталога `build`.

```sh
cmake -S . -B build
cmake --build build
cd build
./target_exec
```

Для Windows с MSVC исполняемый файл обычно находится в `build/Debug/target_exec.exe`:

```powershell
cmake -S . -B build
cmake --build build --config Debug
.\build\Debug\target_exec.exe --demo
ctest --test-dir build -C Debug --output-on-failure
```

Для Windows с MinGW/Ninja предварительно добавьте в PATH каталоги с `g++`,
`cmake` и `ninja`, затем:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
.\build\target_exec.exe --demo --csv demo.csv
ctest --test-dir build --output-on-failure
```

CMake не устанавливает компилятор. При смене генератора используйте новый каталог сборки.
Для переноса MinGW-сборки на другой компьютер могут потребоваться DLL среды MinGW;
рекомендуется собирать из исходников. Готовые бинарники в архив не включены.

## Демонстрация

```sh
./build/target_exec --help
./build/target_exec --demo --csv demo.csv
ctest --test-dir build --output-on-failure
```

Начало вывода:

```text
packets=6 bytes=344 ipv4=4 other=1 malformed=1
Protocols
  ICMP packets=1 bytes=98
  OTHER_IPV4 packets=1 bytes=60
  TCP packets=1 bytes=60
  UDP packets=1 bytes=74
```

Далее выводятся IP-адреса: источник `192.0.2.1`, получатель `198.51.100.2`,
по 4 пакета и 292 байта в каждой группе. Это искусственные заголовки для проверки
анализатора, а не реальный сетевой обмен; контрольные суммы не вычисляются.
Эталон CSV: `examples/demo.csv`.

## Захват через libpcap (Linux)

Для Debian/Ubuntu нужны средства сборки и пакет разработки libpcap:

```sh
sudo apt install build-essential cmake libpcap-dev
cmake -S . -B build-pcap -DNETSCOPE_WITH_PCAP=ON
cmake --build build-pcap
./build-pcap/target_exec --list
sudo ./build-pcap/target_exec --interface eth0 --duration 10 --filter "ip" --csv report.csv
./build-pcap/target_exec --read sample.pcap --filter "tcp" --csv offline.csv
```

Подставьте имя своего Ethernet-интерфейса. Захватывайте только разрешённый вам
учебный трафик. Для чтения файла повышенные права обычно не нужны.
Режим захвата работает без promiscuous mode, по умолчанию 10 секунд;
`--duration` принимает 1–3600 секунд. Результат выводится после завершения сеанса.
Пустой сеанс завершается с нулевыми счётчиками. CSV записывается с заменой файла.

`--filter` — выражение BPF libpcap, применяется до подсчёта. PCAP обрабатывается до EOF.
При отключённой libpcap режимы `--list`, `--interface`, `--read` возвращают код 1
с объяснением. `--demo` не принимает фильтр или длительность.

## Что именно учитывается

Байты — сумма исходных длин кадров (`pcap_pkthdr.len`), а не длина IP-полезной
нагрузки или объём файла PCAP. Общий счётчик включает все переданные анализатору
кадры. Валидные IPv4 входят в таблицы протоколов, source и destination;
остальные EtherType входят в `other`. Короткий или некорректный Ethernet/IPv4
заголовок входит в `malformed`. Эти счётчики не измеряют потери в драйвере.
Для усечённого кадра достаточно полного IPv4-заголовка; полезная нагрузка не нужна.

IP-группы источников и получателей — два отдельных представления одного трафика;
их суммы нельзя складывать между собой. `OTHER_IPV4` — остальные номера протоколов IPv4.
IPv4-фрагменты учитываются как отдельные пакеты по полю Protocol без сборки потока.
Контрольная сумма и транспортные заголовки не проверяются.

IPv6, VLAN, Linux cooked capture (включая интерфейс `any` с таким типом канала),
loopback-кадры, дешифрование, TCP reassembly и графический интерфейс не реализованы.
Не-Ethernet тип канала отклоняется; IPv6/VLAN на Ethernet считаются `other`.
Размер таблиц растёт с числом уникальных IP; для первой версии сеансы ограничены
по времени, но отдельного лимита памяти нет. PCAPNG доступен лишь при поддержке
используемой libpcap, отдельно не заявляется и не проверялся.

## Структура

```text
src/            main.cpp, packet_parser.cpp, statistics.cpp, demo_source.cpp, capture.cpp
include/        соответствующие публичные .h
cmake/          FindPCAP.cmake
tests/          проверка границ заголовков и статистики
examples/       эталон demo.csv
docs/           SRS в PDF и Word, UML в PNG и PlantUML, протокол проверки
CMakeLists.txt  цели netscope_core, target_exec и core_tests
```

Внешние библиотеки C++: стандартная библиотека; опционально **libpcap**.
Внутренний разбор заголовков и агрегирование реализованы в проекте.
Для документации использованы python-docx и Pillow; они не нужны для сборки C++.

## Статус проверки

Windows, GCC 15.2.0, Ninja, CMake 4.5.1: конфигурация, компиляция,
демонстрационный запуск и 3 теста CTest прошли. CSV проверен по эталонным значениям.
Ветка libpcap написана, но её сборка и реальный захват в этой среде не проверены:
перед защитой выполнить Linux-сценарии из `docs/Проверка.md`.

## Источники

- [API libpcap](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap/pcap.h)
- [CMake: CXX_STANDARD](https://cmake.org/cmake/help/latest/prop_tgt/CXX_STANDARD.html)
- [CMake: target_include_directories](https://cmake.org/cmake/help/latest/command/target_include_directories.html)

Требования и учебная спецификация находятся в `docs/NetScope_SRS.pdf`.
