<!--
  ServerQalqon: https://github.com/Yescrypt/ServerQalqon
  Copyright (c) 2026/2027 Omadbek Xusanboyev (oultris). MIT License.
-->
<img src="assets/banner.png" alt="ServerQalqon: Linux serveringiz qalqoni, Telegram'da" width="100%">

<h1 align="center">ServerQalqon: Linux serveringiz qalqoni</h1>

<p align="center"><a href="README.md">English</a> · <b>O&#39;zbekcha</b></p>

<p align="center">
  <b>Serveringiz eskiryapti, lekin buni hech kim aytmayapti.</b><br>
  ServerQalqon eskirgan, ochiq qolgan va buzib kirilgan narsalarni topadi<br>va Telegram'da oddiy tilda, o'zbekcha yoki inglizcha tushuntiradi.
</p>

<p align="center">
  <a href="https://github.com/Yescrypt/ServerQalqon/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Yescrypt/ServerQalqon/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0B1220"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-38BDF8?style=for-the-badge&labelColor=0B1220"></a>
  <img alt="Ubuntu 22.04+, Debian 12+" src="https://img.shields.io/badge/Ubuntu%2022.04%2B%20·%20Debian%2012%2B-supported-22C55E?style=for-the-badge&labelColor=0B1220">
  <a href="https://github.com/Yescrypt/ServerQalqon/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/Yescrypt/ServerQalqon?style=for-the-badge&color=10B981&labelColor=0B1220"></a>
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Telegram" src="https://img.shields.io/badge/Telegram%20bot-26A5E4?style=flat-square&logo=telegram&logoColor=white">
  <img alt="systemd" src="https://img.shields.io/badge/systemd-30D475?style=flat-square&logo=systemd&logoColor=white">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-111A2E?style=flat-square">
</p>

<p align="center">
  <a href="#features">Imkoniyatlar</a> ·
  <a href="#quick-start">Boshlash</a> ·
  <a href="#commands">Buyruqlar</a> ·
  <a href="#blocking">Bloklash</a> ·
  <a href="#security">Xavfsizlik</a> ·
  <a href="#faq">FAQ</a>
</p>

---

**ServerQalqon** o'z serveringiz va o'z Telegram botingiz uchun yozilgan kichik Go dasturi. U loyihalaringizni, tizimni, ochiq portlarni, SSH sozlamasini va kirishlarni tekshiradi. Har muammo nima ekani, nega muhimligi va uni tuzatadigan aniq buyruq bilan keladi. Siz tuzatasiz, **Qildim** tugmasini bosasiz, u qayta tekshiradi.

<p align="center">
  <img src="assets/demo.gif" alt="ServerQalqon o'rnatilishi va Telegram'dagi birinchi xabarlar" width="100%">
</p>
<p align="center"><sub>Rasmlar dasturning o'z matnlaridan, namuna ma'lumot bilan chizilgan.</sub></p>

> [!NOTE]
> ServerQalqon oxirgi sinovlarda, **reliz hali chiqmagan**, shuning uchun bir qatorli o'rnatish hozircha ishlamaydi. Ungacha [manba koddan yig'ing](README.md#build-from-source) (inglizcha).

<a id="features"></a>

## Imkoniyatlar

- **Loyihalar.** Node.js, PHP (Composer) va Python'dagi zaif paketlar va qo'llab-quvvatlanmaydigan versiyalar, ishlab turgan Docker konteynerlari ichida ham.
- **Tizim.** Kutayotgan xavfsizlik yangilanishlari, o'chiq avtomatik yangilash, restart kutayotgan dasturlar va yadro.
- **Ochiq portlar.** Hammaga ochiq baza, panel va AI serverlari, Docker UFW'ni chetlab ochganlari ham. Yangi port darhol aytiladi.
- **SSH va maxfiy fayllar.** Parol bilan kirish, sayt hammaga berib yuborayotgan `/.env` va `/.git`.
- **Kim kirdi.** Yangi joydan kirilsa, darhol xabar. Ko'p xato urinishdan keyin kirilsa, qizil xabar. Tashqariga ulangan reverse yoki bind shell ham aytiladi.
- **Bu kim?** Bitta tugma manzilning davlati, shahri, provayderi, tarmog'i va whois ma'lumotini ko'rsatadi.
- **Bloklash**, xohlasangiz: 1 soat, 1 kun yoki 7 kunga, bitta tugma bilan. Serverda yoqmaguningizcha o'chiq.
- **Aniq buyruqlar.** Xavfsiz versiya, biror narsa buzilish xavfi va nusxalanadigan buyruq. ServerQalqon uni o'zi bajarmaydi.
- **Rostgo'y.** Tekshirib bo'lmagan narsa "noma'lum" deyiladi, "yaxshi" emas.

<p>
  <img src="assets/screenshots/login.png" alt="Ko'p xato urinishdan keyin kirish" width="49%">
  <img src="assets/screenshots/address.png" alt="Manzil haqida" width="49%">
  <img src="assets/screenshots/report.png" alt="Hisobot" width="49%">
  <img src="assets/screenshots/block.png" alt="Manzilni bloklash" width="49%">
</p>

<a id="quick-start"></a>

## Boshlash

Ubuntu 22.04+ yoki Debian 12+ (systemd bilan), amd64 yoki arm64 kerak.

1. Telegram'da [@BotFather](https://t.me/BotFather) ga `/newbot` yozing va bergan tokenini saqlab turing.
2. Serverda o'rnatuvchini ishga tushiring. U nima o'rnatilishini ko'rsatadi va avval rozilik so'raydi.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
   ```

   Avval o'qib chiqmoqchi bo'lsangiz: `curl -fsSLO` bilan yuklab oling, `less install.sh`, keyin `sh install.sh`.

3. Token so'ralganda uni qo'ying. Ekranda faqat yulduzchalar ko'rinadi:

   ```text
   Token kiritish
   SQ> **********************************************
   ```

4. Ekrandagi kodni Telegram'da botingizga yuboring. Birinchi hisobot bir necha daqiqada keladi.

Skript paketning imzosi va hash'ini tekshiradi. Ochiq kalit skriptning o'zida turadi: imzo reliz faylini almashtirishdan himoya qiladi, lekin repozitoriyning o'zi egallansa, yordam bermaydi. Qo'lda o'rnatish [inglizcha README](README.md#by-hand) da.

<a id="commands"></a>

## Buyruqlar

| Telegram'da | Nima qiladi |
|---|---|
| `/holat` | ball va ochiq ishlar |
| `/tekshir` | hozir tekshirish |
| `/port` | ochiq portlar va ularni kim ochgani |
| `/kim` | SSH orqali kim kirgan, kim urinib ko'rgan |
| `/ip 203.0.113.5` | bitta manzil haqida hammasi |
| `/blok` | bloklangan va hech qachon bloklanmaydigan manzillar |
| `/yashirin` | siz yashirgan topilmalar |
| `/til` | o'zbekcha yoki inglizcha |

| Serverda | Nima qiladi |
|---|---|
| `sudo serverqalqon scan` | bir marta tekshirib, terminalda ko'rsatadi |
| `sudo serverqalqon setup --new-code` | egasini ulash uchun yangi kod |
| `sudo serverqalqon setup --new-token` | boshqa bot tokeni |
| `sudo serverqalqon setup --blocking on` | bloklashni yoqish yoki `off` bilan o'chirish |
| `sudo serverqalqon blocking clear` | hammani blokdan chiqarish |

<a id="blocking"></a>

## Manzilni bloklash

Boshida o'chiq. Yoqish uchun serverda (`nftables` kerak):

```sh
sudo serverqalqon setup --blocking on
```

U siz ishlaydigan manzillarni so'raydi, ularni keyin bloklab bo'lmaydi. Shundan keyin Telegram'dagi manzil kartasida tugmalar chiqadi: 1 soat, 1 kun yoki 7 kunga bloklash, blokdan chiqarish, hech qachon bloklamaslik. `/blok` ikkala ro'yxatni ko'rsatadi, `/ip 203.0.113.5` istalgan manzilni ochadi.

- Blok o'sha manzildan keladigan yangi ulanishlarga hamma portni yopadi, Docker portlarini ham. Ichkariga kirib bo'lgan odam ichkarida qoladi, uni chiqarish tartibi xabarda yoziladi.
- `nftables` da o'zining alohida jadvalini ishlatadi, UFW, Docker va fail2ban qoidalariga tegmaydi.
- Xato bloklab qo'ysangiz: `sudo serverqalqon blocking clear` yoki `--blocking off`. SSH ochilmasa, provayder konsolidan kiring.

## Nimani ko'rmaydi

- Ba'zan bekorga ogohlantiradi, ba'zan nimanidir o'tkazib yuboradi. Buni kamaytirish mumkin, nolga tushirib bo'lmaydi.
- O'zingiz yozgan koddagi xatolar (masalan, SQL injection) topilmaydi. Bu pentest o'rnini bosmaydi.
- 100 ball "server xavfsiz" degani emas. U "tekshirilgan joyda muammo topilmadi" degani.
- Root olgan hujumchi botni o'chirishi yoki aldashi mumkin. OpenSSH'dan o'tmagan kirishlar va pipe yoki tunnel ortiga yashiringan shell ko'rinmaydi.
- Telegram'dagi bot chatlari end-to-end shifrlanmagan.
- Tekshirilmaydi: Go, Ruby va Java loyihalari, to'xtatilgan konteynerlar, Podman, Apache va Caddy saytlaridagi maxfiy fayllar. To'liq ro'yxat: [xavfsizlik modeli](docs/SECURITY-MODEL.md#what-the-collector-may-miss) (inglizcha).
- ServerQalqon sertifikatlanmagan. O'zbekistonda davlat organlari va muhim axborot infratuzilmasi uchun himoya vositalari majburiy sertifikatlanadi (O'RQ-764, 19-modda), shuning uchun u ular uchun mo'ljallanmagan.

## Nima qilmaydi

- Hech narsani o'zgartirmaydi: yangilamaydi, sozlama va servislarga tegmaydi. Yagona istisno bloklash, u boshida o'chiq.
- Bulut ham, markaziy server ham yo'q: bot sizniki, serveringizda ishlaydi.
- Telemetriya yo'q, ochiq port yo'q.
- Telegram'dan yuborilgan buyruq serverda bajarilmaydi.

## Serverdan nima chiqadi

| Qayerga | Nima ketadi |
|---|---|
| O'zingizning Telegram botingiz | serverga o'zingiz bergan nom, loyiha, paket va konteyner nomlari, papkalar, port raqamlari, kirgan yoki urinib ko'rganlarning user nomi va IP manzili |
| OSV (osv.dev) | paket nomi va versiyasi |
| npm, PyPI, Packagist | yangilash kerak bo'lgan paketning nomi, PyPI'ga yangi versiyasi ham |
| EPSS (first.org) | CVE raqamlari |
| RIPEstat (ripe.net) | IP manzil, faqat siz tugmasini bossangiz yoki `/ip` yozsangiz |
| CISA KEV, endoflife.date, GitHub | hech narsa, tayyor ro'yxat yuklab olinadi |

Ichki paketlaringiz nomi hech qayerga ketmasligi uchun sozlamada `private_scopes` bor. Xabar va so'rovlarga parol, fayl mazmuni va server manzili yozilmaydi. Lekin har qanday sayt kabi, bu xizmatlar ham so'rov qaysi manzildan kelganini ko'radi. Loyiha papkasi domeningiz nomi bilan atalgan bo'lsa, u nom Telegram'ingizga boradi.

<a id="security"></a>

## Xavfsizlik

Ikki jarayon bor. Internetga chiqadigani root emas. Root bo'lib ishlaydigani internetga chiqmaydi, parametr olmaydi va faqat o'qiydi. Bloklash yoqilsa, uchinchi jarayon ishlaydi, u ham root emas. Har biri buzilsa hujumchi nima olishi [xavfsizlik modelida](docs/SECURITY-MODEL.md) yozilgan. Zaiflik topsangiz: [SECURITY.md](SECURITY.md).

## FAQ

**fail2ban o'rnini bosadimi?** Yo'q. ServerQalqon hech kimni o'zi bloklamaydi. fail2ban shovqinni to'xtatadi, ServerQalqon esa kim kirganini va nima ochiqligini aytadi.

**Paketlarimni o'zi yangilaydimi?** Yo'q. Buyruqni ko'rsatadi, qarorni siz qilasiz: yangilanish saytni buzishi mumkin.

**Og'irmi?** Sinovimizda tekshiruvlar orasida 22 MB atrofida xotira oldi. systemd har qismni 300 MB dan, botni protsessorning chorak qismidan oshirmaydi.

**Bitta botdan bir necha kishi foydalana oladimi?** Bitta bot bitta egasi va bitta server uchun. Begonalarga javob bermaydi.

**Telegram'imni o'g'irlashsa-chi?** Topilmalaringizni ko'radi, bloklash yoqilgan bo'lsa, siz himoyalamagan manzillarni bloklay oladi. Serverda hech narsa ishga tushira olmaydi. Telegram'da ikki bosqichli tekshiruvni yoqing.

## Yangilash va o'chirish

Yangilash: o'rnatish buyrug'ini qayta ishga tushiring. Sozlama, token va baza saqlanadi.

```sh
sudo apt remove serverqalqon   # servislar to'xtaydi, sozlama va baza qoladi
sudo apt purge serverqalqon    # sozlama, token, baza va user o'chadi
```

O'chirilgandan keyin ham token Telegram'da ishlayveradi: @BotFather'da `/revoke` qiling.

## Hissa qo'shish

[Qanday yordam berish](CONTRIBUTING.md) · [Reja](ROADMAP.md) · [O'zgarishlar](CHANGELOG.md) · [Sinov muhiti](lab/README.md) · [Xavfsizlik siyosati](SECURITY.md) (inglizcha)

## Litsenziya

[MIT](LICENSE) © 2026/2027 Omadbek Xusanboyev (oultris)

---

Muallif: **oultris** · [GitHub](https://github.com/Yescrypt) · [LinkedIn](https://www.linkedin.com/in/oultris) · [Telegram](https://t.me/oultris_agent) · [Telegram kanal](https://t.me/CyberSecurityVakansiya)
