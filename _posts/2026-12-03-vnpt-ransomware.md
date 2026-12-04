---
title: "VNPT Ransomware Lab 2026 | SOC Investigation Write-up"
date: 2026-12-03 16:45:00 +0700
categories: [CyberDefenders, SOC Investigation]
tags: [ransomware, linux, dfir, auditd, timeline-explorer, incident-response]
image:
  path: /assets/img/vnpt-ransomware/media/image3.png
---

> Bài viết chuyển thể từ báo cáo điều tra VNPT Ransomware Lab của Vũ Hà. Đây là bài lab điều tra offline; các địa chỉ và hiện vật được trình bày trong phạm vi dữ liệu lab. Thời gian trong timeline dùng UTC+7.

## Bối cảnh

Phân tích bộ dữ liệu `cllf` thu thập từ máy chủ Billing-System-VM để xác định dấu hiệu ransomware, nguồn xâm nhập, leo thang đặc quyền, persistence và phạm vi ảnh hưởng.

## Timeline tổng hợp

| Thời điểm (23/03/2026, UTC+7) | Dấu vết | Nhận định |
|---|---|---|
| 14:30:56–14:31:39 | Nhiều POST đăng nhập trả 401, sau đó 302 | Nghi vấn brute force; chưa xác nhận đăng nhập thành công chỉ từ status. |
| 14:36:12 | Apache error log liên quan payment2.jpg.php, PID 1395 | Tương quan với socket tới 10.10.10.45:4444 trong dữ liệu tiến trình. |
| Sau khi có shell | Chuỗi PID 1985 → 2064 → 2065 → 2066 → 2067; useradd PID 2100 | Dấu hiệu leo quyền từ www-data và tạo sys_admin. |
| Trước giai đoạn mã hóa | Script .apt_updater.sh, cron apt-updater | Persistence và chức năng thu thập dữ liệu/C2; chưa xác nhận exfiltration thành công. |
| 16:35:03–16:35:11 | Khoảng nghi vấn theo metadata trong báo cáo | Nhiều file .locked và thông báo khôi phục; mốc bắt đầu chính xác cần kiểm chứng. |
| 16:35:08.306 | Audit event 3588, openssl, AUID sys_admin, UID/EUID root | Xác nhận thực thi chương trình mã hóa trong phiên liên quan. |

Các sự kiện chưa có timestamp được kiểm chứng không được gán giờ cụ thể. Phần dưới trình bày cách điều tra từ hậu quả trên filesystem và truy ngược đến nguồn xâm nhập.

## Phase 1: Recon nguồn dữ liệu

Đầu tiên, sử dụng lệnh tree với thư mục cllf để xem thử chúng ta đang có những gì, ví dụ:

![Bằng chứng 1](/assets/img/vnpt-ransomware/media/image1.png)

Với cách làm này, ta có thể nắm được bức tranh tổng quát như sau:

Cây thư mục có 43 thư mục và 217 file, nhìn vào các tên thư mục, ta nhận ra đây không phải bản sao toàn bộ ổ đĩa của máy chủ, mà có vẻ là một bộ dữ liệu được thu thập có chọn lọc để phục vụ điều tra sự cố.

Điều đó rất quan trọng vì chúng ta đang điều tra offline, không thể trực tiếp thực thi các lệnh như ps, netstat, last trên máy chủ bị tấn công. Thay vào đó, chúng ta phải đọc kết quả của những lệnh đã được thu thập trước đó.

| Thư mục | Thông tin có thể khai thác |
|---|---|
| ACCOUNTS           | Tài khoản, UID, group, quyền hạn                 |
| DISKS              | Ổ đĩa, phân vùng, filesystem                     |
| HIDDEN_FILE_FOLDER | File và thư mục ẩn                               |
| HISTORIES          | Lịch sử thực thi lệnh                            |
| LOGS_FULL          | Nhật ký gốc của hệ thống và dịch vụ              |
| PORTS              | Kết nối mạng, socket, cổng, tiến trình liên quan |
| PROCESS            | Tiến trình, PID, command line, executable        |
| SCHEDULE_TASKS     | Cronjob, tác vụ định kỳ, persistence             |
| SYS_LOGS           | Nhật ký hoạt động của hệ điều hành               |
| SYSTEM_INFO        | Thông tin máy chủ, metadata của file             |
| WEBSERVERSCRIPTS   | Mã nguồn web, script, webshell tiềm năng         |
| SUSPICIOUS         | Các file được công cụ thu thập đánh dấu đáng ngờ |

Đặc biệt với phần LOGS_FULL, ta có được những nguồn log từ máy chủ Apache (Error, Access), log từ journal và audit, v.v

## Phase 2: Điều tra 12 câu hỏi

### Câu 1. Dấu hiệu nào cho thấy hệ thống đã bị mã hóa và thời điểm bắt đầu là khi nào?

Phía dữ liệu thu được ta có 1 file metadata của các file trong hệ thống.

Để đọc dễ hơn và có thể trích xuất được những thông tin cần thiết, ta sử dụng timeline explorer (được anh mentor chỉ, chứ ban đầu tôi sử dụng grep những pattern của Ransomware, tuy nhiên nguy cơ miss rất cao).

![Bằng chứng 2](/assets/img/vnpt-ransomware/media/image2.png)

![Bằng chứng 3](/assets/img/vnpt-ransomware/media/image3.png)

Báo cáo gốc khoanh vùng hoạt động nghi vấn từ 16:35:03 đến 16:35:11 ngày 23/03/2026 (UTC+7). Timeline cho thấy nhiều file mang hậu tố `.locked` và thông báo khôi phục dữ liệu. Metadata là ảnh chụp trạng thái, không ghi lại trực tiếp thao tác đổi tên. Mốc 16:35:03 là đầu khoảng nghi vấn theo báo cáo; bằng chứng audit OpenSSL được trích bên dưới xác nhận một lần thực thi lúc 16:35:08.306. Cần đối chiếu sự kiện thực thi sớm nhất để xác định chính xác thời điểm bắt đầu mã hóa.

### Câu 2. Command thực hiện việc mã hóa ? User nào là người thực hiện? (\*)

Khi một chương trình mã hóa dữ liệu được thực thi trên Linux, những dấu vết có thể được để lại:

| Nguồn bằng chứng | Thông tin có thể tìm thấy                 | Mức độ ưu tiên |
|------------------|-------------------------------------------|----------------|
| Audit Log        | Câu lệnh, tham số, PID, PPID, UID, AUID   | Rất cao        |
| HISTORIES        | Lịch sử câu lệnh của người dùng           | Cao            |
| PROCESS          | Tiến trình và dòng lệnh đang thực thi     | Trung bình     |
| SYS_LOGS         | Phiên đăng nhập, sudo, hoạt động hệ thống | Cao            |
| ACCOUNTS         | Ánh xạ UID với tên tài khoản              | Đối chiếu      |
| SYSTEM_INFO      | Thời điểm và hậu quả của hành vi          | Đối chiếu      |

Theo tìm hiểu, khi thực hiện hành vi mã hóa file, attacker có 2 khả năng chính để thực hiện mã hóa:

1.  Sử dụng các công cụ encrypt có sẵn như OpenSSL, GPG

2.  Sử dụng mã độc: python, shell, script, v.v

Tuy nhiên nếu thực hiện grep theo cách này thì khá may rủi, bởi vì có rất nhiều tool encrypt, và mỗi loại ransom thì sẽ có một pattern khác nhau.

Vì vậy cách grep tôi sẽ trình bày ở cuối cùng, còn đầu tiên, tôi sẽ thực hiện thống kê các tiến trình thực hiện trong vòng 16:35 23/3/2026 trong auditlog, để thực hiện việc này, ta có thể sử dụng cmd sau:

```bash
find . -name "audit.log" \
-exec grep -E 'audit\(17742585[0-5][0-9]\.' {} + \
| grep -E 'syscall=(59|322)\b' \
| grep -oE 'comm="[^"]+"' \
| sort \
| uniq -c \
| sort -nr
```

Trong đó:

\- comm: tên chương trình thực thi.

\- sort: gom các tên chương trình giống nhau về cạnh nhau.

\- uniq -c: đếm số lần xuất hiện.

\- sort -nr: sắp xếp theo số lượng giảm dần.

Ta có kết quả: 

![Bằng chứng 4](/assets/img/vnpt-ransomware/media/image4.png)

Ở đây ta có 248 lần whoami, 248 lần openssl, ở đây ta có nghi vấn mã độc dùng openssl để thực hiện mã hóa, ta tiến hành trace theo manh mối này:

Thực hiện kiểm tra bằng câu lệnh grep trong file log txt của audit:

```bash
grep -niE 'openssl|aes-256|gpg|encrypt|\.locked' \
LOGS_FULL/var/log/audit/audit.log
```

Ta phát hiện log quan trọng:

![Bằng chứng 5](/assets/img/vnpt-ransomware/media/image5.png)

```text
17921:type=SYSCALL msg=audit(1774258508.306:3588): arch=c000003e syscall=59 success=yes exit=0 a0=6221acfdfe60 a1=6221acfe03a0 a2=6221acfdc4f0 a3=1 items=2 ppid=4386 pid=4387 auid=1001 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts1 ses=85 comm="openssl" exe="/usr/bin/openssl" subj=unconfined key="exec_log"ARCH=x86_64 SYSCALL=execve AUID="sys_admin" UID="root" GID="root" EUID="root" SUID="root" FSUID="root" EGID="root" SGID="root" FSGID="root"
17922:type=EXECVE msg=audit(1774258508.306:3588): argc=11 a0="openssl" a1="enc" a2="-aes-256-cbc" a3="-salt" a4="-pbkdf2" a5="-in" a6="/home/sys_admin/snap/snapd-desktop-integration/253/.config/fontconfig/fonts.conf" a7="-out" a8="/home/sys_admin/snap/snapd-desktop-integration/253/.config/fontconfig/fonts.conf.locked" a9="-k" a10="labkey123"
17924:type=PATH msg=audit(1774258508.306:3588): item=0 name="/usr/bin/openssl" inode=929644 dev=08:02 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0OUID="root" OGID="root"
```

Với 11 đối số được truyền vào, ta có thể dựng lại cmd:

```bash
openssl enc -aes-256-cbc -salt -pbkdf2 \
-in /var/www/html/data/exports/billing_export_12.csv \
-out /var/www/html/data/exports/billing_export_12.csv.locked \
-k labkey123
```

Với AUID là sys_admin và được thực thi dưới quyền root.

### Câu 3. User trên thực thi mã độc qua local console hay SSH? Nếu SSH thì từ IP nào?

Với việc tìm trong HISTORIES không có câu lệnh nào liên quan, đến đây ta đã chuyển nghi vấn sang SSH. Ta chuyển hướng điều tra sang nguồn log journal với những sự kiện đăng nhập:

```bash
grep -ni 'sshd' SYS_LOGS/journalctl_x.txt \
| grep -i 'sys_admin'
```

Ta được:

![Bằng chứng 6](/assets/img/vnpt-ransomware/media/image6.png)

Đến đây ta có thể kết luận được, tài khoản sys_admin được đăng nhập từ một phiên ssh và từ địa chỉ 10.10.10.45.

### Câu 4. Ai đã tạo user trên ?

Để tìm kiếm event liên quan đến tạo user sys_admin, ta thực hiện tìm kiếm trong nguồn journal với các từ khóa liên quan như useradd\|adduser:

```bash
grep -niE 'useradd|adduser' SYS_LOGS/journalctl_x.txt
```

Ta có:

![Bằng chứng 7](/assets/img/vnpt-ransomware/media/image7.png)

Dựa vào kết quả ta có thể biết được command thực hiện là: /usr/sbin/useradd -m -s /bin/bash sys_admin và đuợc thực thi dưới định danh root.

Dựa vào PID là 2100, ta điều tra xem thử PPID của tiến trình này là gì, với câu lệnh:  
```bash
grep -nE '\bpid=2100\b' LOGS_FULL/var/log/audit/audit.log  
```
Với tham số \b để đảm bảo pid=2100 không phải nằm trong nhóm từ nào khác

Ta có kết quả:

![Bằng chứng 8](/assets/img/vnpt-ransomware/media/image8.png)

Sau khi pivot PPID của PID=2100, ta biết được tiến trình cha của PID=2100 này có AUID=unset, có nghĩa là nó không phải của một phiên đăng nhập thông thường, có thể qua lỗ hổng hoặc mã độc nào đó bị từ trước.

### Câu 5. Attacker đã lợi dụng cấu hình sai trên hệ thống để sử dụng chương trình nào nhằm leo quyền lên root? câu lệnh đã thực thi là gì?

Kế thừa từ câu 4, ta thấy được 2067 là PPID của 2100, mà 2100 là tiến trình có quyền root ngay từ đầu, vậy pivot theo 2067 xem tiếp nguồn gốc của nó là ai, vẫn dùng grep, ta có:

![Bằng chứng 9](/assets/img/vnpt-ransomware/media/image9.png)

PPID là 2066, vậy ta pivot tiếp:

![Bằng chứng 10](/assets/img/vnpt-ransomware/media/image10.png)

![Bằng chứng 11](/assets/img/vnpt-ransomware/media/image11.png)

Tiếp tục pivot cho đến khi biết được PPID của 2065 là 2064, và của 2064 là 1985 với thông tin như trên:

type=USER_CMD  
pid=2064  
uid=33  
auid=4294967295  
cwd="/"  
cmd=707974686F6E33202D6320696D706F7274206F733B206F732E73797374656D28222F62696E2F626173682229  
exe="/usr/bin/sudo"  
res=success  
UID="www-data"

Decode dòng cmd kia, ta được:

![Bằng chứng 12](/assets/img/vnpt-ransomware/media/image12.png)

python3 -c import os; os.system("/bin/bash")

Vậy ta có chain như sau:

PID 1985 gọi ra 2064 để thực thi Python dưới quyền root với tài khoản dịch vụ: www-data

Câu lệnh này gọi /bin/bash với quyền root.

Vậy ta tiếp tục thực hiện kiểm tra xem tài khoản www-data trong thư mục ACCOUNTS xem thử nó được cấu hình quyền như nào:

![Bằng chứng 13](/assets/img/vnpt-ransomware/media/image13.png)

Cấu hình này cho phép tài khoản www-data sử dụng Python3 với quyền root mà không cần nhập mật khẩu, đồng thời không giới hạn tham số truyền vào Python.

Đây chính là cấu hình sai mà câu hỏi nhắc đến.

### Câu 6. Ngoài mã độc mã hóa, attacker còn drop mã độc nào nữa không ? Nếu có thì nó persistence như thế nào ?

Sau khi có quyền root, khả năng attacker sẽ drop thêm mã độc, khả năng là backdoor sau đó kết hợp thêm Persistence. Vì đăng nhập từ xa qua ssh nên khả năng attacker sẽ dùng các tool như curl hay get để tải file độc về, ta sử dụng grep theo 2 từ khóa này để xem có event nào không:

![Bằng chứng 14](/assets/img/vnpt-ransomware/media/image14.png)

Theo như những gì được tìm thấy, ta có thể dễ dàng xâu chuỗi lại, dựa trên các sự kiện curl và các bản ghi liên quan đến script, sau đó ta có thể phát hiện được thêm nhiều event nữa:

1.  Đầu tiên là tải file update.sh từ chính địa chỉ của attacker, sau đó ném vào /tmp/.apt_updater.sh, đây là thư mục tạm thường có quyền ghi

2.  Ghi nhận dấu hiệu gửi dữ liệu tới domain khác; chưa xác nhận máy chủ đích đã nhận thành công

Để xem thử chính xác cái file kia có chức năng gì, ta xem thử vòng đời của nó thế nào, cụ thể là khi tải xong nó làm những cái gì:

![Bằng chứng 15](/assets/img/vnpt-ransomware/media/image15.png)

Ta thấy lần lượt nó được cấp quyền thực thi:

chmod +x /tmp/.apt_updater.sh

Sau đó script được thực thi:

/bin/bash ./tmp/.apt_updater.sh

Tiếp đó, script thực hiện thao tác sao chép:

cp /tmp/.apt_updater.sh /usr/local/bin/apt-updater.sh

Và thiết lập quyền cho cron job: chmod 644 /etc/cron.d/apt-updater

Đến đây ta biết được rằng có cơ chế persistence qua cron job, còn cụ thể hành vi của nó là gì thì ta tiến hành phân tích mã nguồn.

Dựa vào 2 log cuối cùng liên quan đến việc file độc này bị nén thành File_Excuteable_TMP.tar.gz (khả năng là do nhân viên forensic thu thập), ta thử mở nó lên và đọc mã nguồn:  

![Bằng chứng 16](/assets/img/vnpt-ransomware/media/image16.png)

Vì nó là file ẩn nên dùng cmd + shift + . để xem, trên window hình như là mục view.

Mở file bash ra, ta có mã nguồn:

![Bằng chứng 17](/assets/img/vnpt-ransomware/media/image17.png)

Đến đây ta có thể khẳng định nó là backdoor với c2 domain là `apache-update-service[.]xyz`

### Câu 7. Tên file mà attacker gửi đến CnC ? Domain của CnC này là gì ?

Trong quá trình điều tra câu 6, ta đã có tên domain và tên file:  
data.tar.gz và `apache-update-service[.]xyz`

### Câu 8. Attacker upload webshell bằng cách lợi dụng lỗ hổng tại đường dẫn nào ? Attacker có phải đăng nhập trước mới upload được không ?

Vì ở câu hỏi đã cho ta gợi ý là webshell, nên ta sẽ thực hiện grep phương thức post nhận tham số của web trong phần access log:

```bash
grep -nE '"POST ' LOGS_FULL/var/log/apache2/access.log
```

![Bằng chứng 18](/assets/img/vnpt-ransomware/media/image18.png)

Ta có thể thấy được các request từ địa chỉ IP của hacker bằng nmap, thử bruteforce trong vòng 1 phút, sau đó được redirect đến một trang khác và tiến hành upload file, tuy nhiên cần điều tra thêm về file đã upload là gì và có đăng nhập thành công không.

Ở đây ta thu hẹp scope tìm kiếm về thư mục upload, tiếp tục grep source ip attacker và có truy cập đến thư mục upload:

![Bằng chứng 19](/assets/img/vnpt-ransomware/media/image19.png)

Ở đây ta thấy được có request liên quan đến việc truyền tham số cmd thông qua request GET đến tài nguyên payment.jpg.php, ở trong kỹ thuật portswiggers, tên file này có phần mở rộng kép (chưa đủ bằng chứng để xác nhận polyglot), có thể liên quan đến việc kiểm tra phần mở rộng không chặt chẽ; chưa đủ bằng chứng về cơ chế bypass, dựa vào source ip, tham số cmd tên file, ta có thể đưa ra kết luận về webshell payment.jpg.php này và thư mục truy cập file là `/uploads/invoice/`; cần phân biệt với endpoint nhận upload. Mã 302 sau chuỗi 401 chưa tự chứng minh đăng nhập thành công hoặc upload bắt buộc xác thực.

### Câu 9. Tên webshell đầu tiên attacker dùng để RCE ?

Dựa vào log câu trước, và dựa theo timestamp, ta biết được tên file attacker để sử dụng rce là payment2.jpg.php, tuy nhiên k thành công do lỗi trả về 404, vậy có thể nó là payment.jpg.php.

### Câu 10. Ngoài file này còn có file nào bất thường được upload nữa không ? nếu có là các file nào ?

Sau khi biết thư mục lưu trữ hóa đơn là /var/www/html/uploads/invoice/, t sử dụng đường dẫn này làm từ khóa điều tra.

Ta xem thử các file đã có trong phần metadata, bởi vì có thể attacker up lên nhưng k access đến:

![Bằng chứng 20](/assets/img/vnpt-ransomware/media/image20.png)

Ở đây readme_restore_files, payment với payment2 ta đã biết là file bất thường, vậy thử xem a.php và 1.jpeg là file gì, nhưng không có kết quả nào được tìm thấy. Vậy kết luận ban đầu là 3 file: readme_restore (Thông báo đòi tiền chuộc :v), payment và payment2.

### Câu 11. Có dấu hiệu attacker tạo reverse shell không? Nếu có thì kết nối đến IP và Port nào ?

![Bằng chứng 21](/assets/img/vnpt-ransomware/media/image21.png)

Để kiểm tra câu hỏi này, ta thực hiện điều tra các process liên quan có gọi socket mạng hay không thông qua thư mục PORTS

Nhưng trước tiên phải biết được process nào có liên quan, ta pivot từ 2 file webshell đã tìm được.  
Thực hiện grep tên 2 file này để xem thử tiến trình nào liên quan đến 2 file này:  

![Bằng chứng 22](/assets/img/vnpt-ransomware/media/image22.png)

Audit thì không thấy có tiến trình nào liên quan đến việc file này liên quan đến tiến trình nào.

Tiếp tục chuyển sang error.log của apache:

![Bằng chứng 23](/assets/img/vnpt-ransomware/media/image23.png)

Hai dòng này chứng minh rằng:

- IP 10.10.10.45 đã gửi request khiến Apache xử lý payment2.jpg.php.

- Tiến trình xử lý request là Apache PID 1395.

Thời điểm là 14:36:12.

Tiếp tục xem thử tiến trình này có liên quan gì đến tạo socket mạng không trong PORTS:

![Bằng chứng 24](/assets/img/vnpt-ransomware/media/image24.png)

Ta thấy được pid này có tạo socket mạng với địa chỉ ip là của attacker và cổng là 4444.

Pivot theo inode 28809 này, ta được:  

![Bằng chứng 25](/assets/img/vnpt-ransomware/media/image25.png)

Điều này củng cố cho việc có hoạt động reverse shell với addr: 10.10.10.45:4444.

### Câu 12. Bên cạnh tấn công qua lỗ hổng web, attacker có thực cách tấn công khác không ? nếu có thì tấn công gì?

Như những gì điều tra được ở câu trước:

10.10.10.45 - - \[23/Mar/2026:14:30:56 +0700\] "POST /api/auth/login.php HTTP/1.1" 401 355 "-" "curl/8.18.0-rc3"

10.10.10.45 - - \[23/Mar/2026:14:30:57 +0700\] "POST /api/auth/login.php HTTP/1.1" 401 355 "-" "curl/8.18.0-rc3"

10.10.10.45 - - \[23/Mar/2026:14:30:58 +0700\] "POST /api/auth/login.php HTTP/1.1" 401 355 "-" "curl/8.18.0-rc3"

...

10.10.10.45 - - \[23/Mar/2026:14:31:38 +0700\] "POST /api/auth/login.php HTTP/1.1" 401 355 "-" "curl/8.18.0-rc3"

10.10.10.45 - - \[23/Mar/2026:14:31:39 +0700\] "POST /api/auth/login.php HTTP/1.1" 302 349 "-" "curl/8.18.0-rc3"

=\> nghi là ngoài qua lỗ hổng web, thì attacker còn thực hiện brute force, với nhiều request đăng nhập gần như mỗi giây 1 lần, hầu hết là 401, nhưng cuối cùng thì được 302


## Tổng kết

Chuỗi bằng chứng phù hợp với hoạt động truy cập web đáng ngờ, webshell, reverse shell, leo thang đặc quyền do cấu hình sudo, tạo tài khoản, persistence qua cron và mã hóa dữ liệu bằng OpenSSL. Các kết luận về đăng nhập web thành công, cơ chế upload, thời điểm mã hóa đầu tiên và kết quả exfiltration vẫn cần đối chiếu thêm với log gốc.
