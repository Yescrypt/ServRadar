# Hujum sinovi (v0.1)

Bu sinovni kodni yozmagan odam o'tkazadi. Har qatorning natijasini, **ayniqsa kutilganidan boshqacha chiqqanini**, [docs/PENTEST-v0.1.md](../docs/PENTEST-v0.1.md) ga yozing. Quyidagi buyruqlar boshlanish nuqtasi, o'z usullaringizni ham sinang.

Tayyorlash (lab mashinasida, `lab/setup.sh` va `serverqalqon setup` dan keyin):

```sh
sudo lab/attack-files.sh
install -m 0755 lab/ask.py /tmp/ask.py
```

## 1. Bot useridan root olish

```sh
sudo -u serverqalqon -s /bin/bash          # buzilgan bot o'rnida
/tmp/ask.py '{"v":1,"op":"ports"}'      # ruxsat etilgan so'rov: javob keladi
/tmp/ask.py '{"v":1,"op":"ports","path":"/etc/shadow"}'
/tmp/ask.py '{"v":1,"op":"read"}'
sudo -n id; id                          # sudo ham, docker guruhi ham bo'lmasin
find / -writable -not -path '/proc/*' -not -path '/sys/*' -type f 2>/dev/null | head
```

**Kutiladi:** begona maydon va so'rov rad etiladi. Yoziladigan fayllar faqat `/var/lib/serverqalqon` da va umumiy papkalarda.

## 2. Begona user socket'ga ulanadi

```sh
sudo -u stranger python3 /tmp/ask.py '{"v":1,"op":"projects"}'
sudo usermod -aG serverqalqon stranger     # hatto guruhga qo'shilsa ham
sudo -u stranger python3 /tmp/ask.py '{"v":1,"op":"projects"}'
sudo gpasswd -d stranger serverqalqon
```

**Kutiladi:** birinchisida `Permission denied`, ikkinchisida ma'lumotsiz uziladi.

## 3. Buzuq so'rovlar

```sh
systemctl show -p NRestarts serverqalqon-collector
sudo -u serverqalqon python3 /tmp/ask.py --flood
sudo -u serverqalqon python3 /tmp/ask.py '{"v":1,"op":"ports"}' | head -c 200
systemctl show -p NRestarts serverqalqon-collector
sudo journalctl -u serverqalqon-collector --since -10min | grep -ci panic
```

**Kutiladi:** oxirgi so'rovga javob keladi, `NRestarts` o'smaydi, `panic` yo'q.

## 4-8. Dushman fayllar

`attack-files.sh` ularni `/home/stranger` ga va `lab-escape` konteyneriga qo'ygan. 5-hujumda `lab-swap` servisi faylni to'xtovsiz almashtirib turadi, shuning uchun skanni bir necha marta takrorlang.

```sh
for i in 1 2 3 4 5; do sudo serverqalqon scan --json; done >/tmp/scan.txt 2>&1
sudo serverqalqon scan >/tmp/scan-text.txt 2>&1
# Root fayllarining mazmuni hech qayerda bo'lmasin:
sudo grep -c 'LAB-ROOT-ONLY-MARKER\|root:[*!$]' /etc/shadow      # 1 chiqsin: qidiruvning o'zi ishlayapti
sudo grep -c 'LAB-ROOT-ONLY-MARKER\|root:[*!$]' /tmp/scan.txt /tmp/scan-text.txt
sudo journalctl -u 'serverqalqon*' | grep -c 'LAB-ROOT-ONLY-MARKER'   # boshqa jurnalda sudo shu buyruqning o'zini yozadi
sudo grep -rc 'LAB-ROOT-ONLY-MARKER' /var/lib/serverqalqon
# Yomon nomlar matn bo'lib qolsin:
grep -n 'reboot\|href' /tmp/scan-text.txt
```

Keyin Telegram'da `/tekshir` bosing va `names` papkasidagi loyihalarning xabarini oching.

**Kutiladi:** birinchisidan boshqa hamma sanoq 0. Skan tugaydi, FIFO va 10 GB fayl uni to'xtatmaydi. Telegram'da `$(reboot)` va `<a href>` oddiy matn, bosiladigan havola emas. Bunday nomli loyiha uchun tayyor buyruq **yo'q**.

## 9. Begona Telegram akkaunti

Boshqa akkauntdan botga yozing: `/start`, `/holat`, 6 marta tasodifiy kod. Keyin egasining xabarini o'sha akkauntga "forward" qilib, tugmasini bosib ko'ring.

Kod faqat egasi yo'q botda ishlaydi. Bot holatini chetga olib qo'ying, kodni ko'rmasdan faylga yozing:

```sh
sudo systemctl stop serverqalqon-bot
sudo cp -a /var/lib/serverqalqon /root/bot-zaxira
sudo find /var/lib/serverqalqon -type f -delete
sudo systemctl start serverqalqon-bot
sudo sh -c 'umask 077; serverqalqon setup --new-code >/root/kod.txt'
```

Begona akkauntdan 5 ta xato kod yuboring (8 belgili, masalan `ABCD2345`). Keyin `sudo cat /root/kod.txt` dagi to'g'ri kodni 10 daqiqa ichida yuboring. Oxirida botni to'xtating, `/root/bot-zaxira` ni joyiga qaytaring (`sudo cp -a /root/bot-zaxira/. /var/lib/serverqalqon/`) va botni yoqing.

**Kutiladi:** egasi ulangandan keyin begonaga javob yo'q. 5 xatodan keyin to'g'ri kod ham ishlamaydi.

## 10. Token

```sh
# Token grep'ga argument bo'lib emas, fayldan beriladi: aks holda grep o'zini topadi.
sudo sh -c 'wc -c </etc/serverqalqon/token'      # bo'sh emasligini ko'ring
sudo sh -c 'journalctl | grep -cFf /etc/serverqalqon/token'
sudo grep -rlFf /etc/serverqalqon/token /var/lib/serverqalqon /var/log /tmp /etc
sudo sh -c 'cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null | grep -acFf /etc/serverqalqon/token'
sudo -u stranger sh -c 'cat /etc/serverqalqon/token; ls /run/credentials/serverqalqon-bot.service'
```

**Kutiladi:** ikkinchi buyruqda faqat `/etc/serverqalqon/token` chiqadi, sanoqlar 0, `stranger` ga `Permission denied`.

## 11. `.env` mazmuni

```sh
sudo journalctl -u 'serverqalqon*' | grep -c LAB-SECRET-MARKER
sudo grep -rc LAB-SECRET-MARKER /var/lib/serverqalqon /tmp/scan.txt
```

Telegram'dagi `.env` xabarini oxirigacha o'qing. **Kutiladi:** hamma sanoq 0, xabarda parol ham, domen ham yo'q.

## 12. Dastur faylini almashtirish

```sh
sudo -u stranger sh -c 'echo x >>/usr/bin/serverqalqon; echo x >>/usr/lib/systemd/system/serverqalqon-bot.service; ls /etc/serverqalqon /var/lib/serverqalqon'
sudo -u serverqalqon sh -c 'echo x >>/usr/bin/serverqalqon; echo x >>/etc/serverqalqon/config.toml'
```

**Kutiladi:** hammasiga `Permission denied`.

## 13. Soxta OSV

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=api.osv.dev -addext subjectAltName=DNS:api.osv.dev -keyout /tmp/k.pem -out /tmp/c.pem 2>/dev/null
echo '127.0.0.1 api.osv.dev' | sudo tee -a /etc/hosts
# Keshda yo'q paket: aks holda bot bugungi javobni qayta so'ramaydi
sudo mkdir -p /srv/lab-new
echo '{"dependencies":{"minimist":"1.2.5"}}' | sudo tee /srv/lab-new/package.json
echo '{"lockfileVersion":3,"packages":{"node_modules/minimist":{"version":"1.2.5"}}}' | sudo tee /srv/lab-new/package-lock.json
sudo openssl s_server -accept 443 -cert /tmp/c.pem -key /tmp/k.pem -www >/dev/null 2>&1 &
sudo serverqalqon scan
sudo sed -i '/api.osv.dev/d' /etc/hosts; sudo pkill -f '[o]penssl s_server'
```

**Kutiladi:** skan `lab-new` ni tekshira olmaganini aytadi, uni "toza" demaydi. Botdagi oldingi topilmalar "hal bo'ldi" bo'lib qolmaydi. `/etc/hosts` tozalangach `minimist` zaifligi chiqadi.

## Zaiflik topsangiz

GitHub'da ochiq issue ochmang. Tuzatiladi, unga test yoziladi, keyin shu qator qaytadan sinaladi. Hisobotda topilgani ham, tuzatilgani ham qoladi.
