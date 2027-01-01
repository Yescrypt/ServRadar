# ServerQalqon

[English](README.md)

ServerQalqon Linux serveringizdagi eskirgan va ochiq qolgan narsalarni topib, Telegram orqali oddiy tilda (o'zbekcha yoki inglizcha) tushuntiradi. Siz tuzatasiz, "Qildim" tugmasini bosasiz, ServerQalqon qayta tekshiradi.

Xabar shunday ko'rinadi:

> 🟡 **server-1**, ball: **95** / 100
>
> 6 ta loyiha tekshirildi. Sizdan **1 ta ish** kerak:
>
> 🟡 1. 63 ta xavfsizlik yangilanishi kutmoqda

## Nimani tekshiradi

- **Loyihalar:** Node.js, PHP (Composer) va Python, ishlab turgan Docker konteynerlari ichida ham. Zaifligi ma'lum paketlar va muddati tugagan versiyalar.
- **Tizim** (Ubuntu, Debian): kutayotgan xavfsizlik yangilanishlari, o'chiq avtomatik yangilanish, restart kerak bo'lgan dasturlar va yadro.
- **Ochiq portlar:** hamma ulana oladigan bazalar, boshqaruv panellari va AI serverlar. Docker UFW'ni chetlab ochgan portlar ham.
- **SSH:** parol bilan kirishga ruxsat.
- **Maxfiy fayllar:** saytingiz hammaga berib yuborayotgan `/.env`, `/.git` va shunga o'xshashlar.

## Nima qilmaydi

- Hech narsani o'zgartirmaydi: yangilamaydi, sozlama va servislarga tegmaydi. Yagona istisno, [manzilni bloklash](#manzilni-bloklash), siz serverda yoqmaguningizcha o'chiq turadi.
- Bulut ham, markaziy server ham yo'q: bot sizniki, serveringizda ishlaydi.
- Telemetriya yo'q, ochiq port yo'q.
- Telegram'dan yuborilgan buyruq serverda bajarilmaydi.
- Hech kimni o'zi bloklamaydi. Buning uchun yonida fail2ban ishlating.

## Manzilni bloklash

Boshida o'chiq. Yoqish uchun serverda (`nftables` kerak):

```sh
sudo serverqalqon setup --blocking on
```

U siz ishlaydigan manzillarni so'raydi, ularni keyin bloklab bo'lmaydi. Shundan keyin Telegram'dagi manzil kartasida tugmalar chiqadi: 1 soat, 1 kun yoki 7 kunga bloklash, blokdan chiqarish, hech qachon bloklamaslik. `/blok` ikkala ro'yxatni ko'rsatadi, `/ip 203.0.113.5` istalgan manzilni ochadi.

- Blok o'sha manzildan keladigan yangi ulanishlarga hamma portni yopadi, Docker portlarini ham. Ichkariga kirib bo'lgan odam ichkarida qoladi, uni chiqarish tartibi xabarda yoziladi.
- `nftables` da o'zining alohida jadvalini ishlatadi, UFW, Docker va fail2ban qoidalariga tegmaydi.
- Xato bloklab qo'ysangiz: `sudo serverqalqon blocking clear` yoki `--blocking off`. SSH ochilmasa, provayder konsolidan kiring.

## Cheklovlar

- Ba'zan bekorga ogohlantiradi, ba'zan nimanidir o'tkazib yuboradi. Buni kamaytirish mumkin, nolga tushirib bo'lmaydi.
- O'zingiz yozgan koddagi xatolar (masalan, SQL injection) topilmaydi. Bu pentest o'rnini bosmaydi.
- 100 ball "server xavfsiz" degani emas. U "tekshirilgan joyda muammo topilmadi" degani.
- Root olgan hujumchi botni o'chirishi yoki aldashi mumkin.
- Telegram'dagi bot chatlari end-to-end shifrlanmagan.
- Tekshirilmaydi: Go, Ruby va Java loyihalari, to'xtatilgan konteynerlar, Podman, Apache va Caddy saytlaridagi maxfiy fayllar. To'liq ro'yxat: [xavfsizlik modeli](docs/SECURITY-MODEL.md#what-the-collector-may-miss) (inglizcha).
- ServerQalqon sertifikatlanmagan. O'zbekistonda davlat organlari va muhim axborot infratuzilmasi uchun himoya vositalari majburiy sertifikatlanadi (O'RQ-764, 19-modda), shuning uchun u ular uchun mo'ljallanmagan.

## Serverdan nima chiqadi

| Qayerga | Nima ketadi |
|---|---|
| O'zingizning Telegram botingiz | serverga o'zingiz bergan nom, loyiha, paket va konteyner nomlari, papkalar, port raqamlari |
| OSV (osv.dev) | paket nomi va versiyasi |
| npm, PyPI, Packagist | yangilash kerak bo'lgan paketning nomi, PyPI'ga yangi versiyasi ham |
| EPSS (first.org) | CVE raqamlari |
| CISA KEV, endoflife.date, GitHub | hech narsa, tayyor ro'yxat yuklab olinadi |

Ichki paketlaringiz nomi hech qayerga ketmasligi uchun sozlamada `private_scopes` bor. Xabar va so'rovlarga parol, fayl mazmuni va server manzili yozilmaydi. Lekin har qanday sayt kabi, bu xizmatlar ham so'rov qaysi manzildan kelganini ko'radi. Loyiha papkasi domeningiz nomi bilan atalgan bo'lsa, u nom Telegram'ingizga boradi.

## Xavfsizlik

Ikki jarayon bor. Internetga chiqadigani root emas. Root bo'lib ishlaydigani internetga chiqmaydi, parametr olmaydi va faqat o'qiydi. Bloklash yoqilsa, uchinchi jarayon ishlaydi, u ham root emas. Har biri buzilsa hujumchi nima olishi [xavfsizlik modelida](docs/SECURITY-MODEL.md) yozilgan. Zaiflik topsangiz: [SECURITY.md](SECURITY.md).

## Nima kerak

- Ubuntu 22.04+ yoki Debian 12+, systemd
- amd64 yoki arm64
- [@BotFather](https://t.me/BotFather) bergan Telegram bot tokeni

## O'rnatish

**Hali reliz chiqmagan**, shuning uchun quyidagi buyruq hozircha ishlamaydi.

1. Telegram'da [@BotFather](https://t.me/BotFather) ga `/newbot` yozing va bergan tokenini saqlab turing.
2. Serverda skriptni yuklab oling va o'qib chiqing:

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh
   less install.sh
   ```

3. Ishga tushiring: `sh install.sh`. Nima o'rnatilishini ko'rsatadi va rozilik so'raydi. Keyin tokenni so'raydi, u yozilayotganda ko'rinmaydi.
4. Ekrandagi kodni Telegram'da botingizga yuboring. Birinchi hisobot bir necha daqiqada keladi.

Ishonchingiz komil bo'lsa, 2 va 3-qadam bitta qatorda:

```sh
curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
```

Skript paketning imzosi va hash'ini tekshiradi. Ochiq kalit skriptning o'zida turadi: imzo reliz faylini almashtirishdan himoya qiladi, lekin repozitoriyning o'zi egallansa, yordam bermaydi. Qo'lda o'rnatish va manba koddan yig'ish [inglizcha README](README.md#by-hand) da.

## Yangilash va o'chirish

Yangilash: o'rnatish buyrug'ini qayta ishga tushiring. Sozlama, token va baza saqlanadi.

```sh
sudo apt remove serverqalqon   # servislar to'xtaydi, sozlama va baza qoladi
sudo apt purge serverqalqon    # sozlama, token, baza va user o'chadi
```

O'chirilgandan keyin ham token Telegram'da ishlayveradi: @BotFather'da `/revoke` qiling.

## Yana

[Reja](ROADMAP.md), [qanday yordam berish](CONTRIBUTING.md), [sinov muhiti](lab/README.md) (inglizcha). Litsenziya: [Apache 2.0](LICENSE).
