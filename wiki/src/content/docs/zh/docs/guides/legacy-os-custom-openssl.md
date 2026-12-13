---
id: legacy-os-custom-openssl
kind: guide
status: published
topic: guides
title: 旧版 Linux 免升系统启用后量子 TLS：隔离源与多密码栈编译
description: 面向 AlmaLinux/Rocky/RHEL 8–9、Debian 11–12 与 Ubuntu 20.04–24.04 的后量子升级攻略：隔离 RPM/DEB 源避坑与 OpenSSL 3.5/AWS-LC/BoringSSL 编译。
summary: 在不重装操作系统、绝不覆盖系统默认 OpenSSL 1.1.1 / 3.0 库的前提下，通过选用 ABI 隔离的 RPM/DEB 软件源，或将 OpenSSL 3.5.6+、AWS-LC、Google BoringSSL 静态编译至独立前缀（/opt/nginx-pqc、/opt/httpd-pqc、/opt/haproxy-pqc），为存量老系统安全启用 X25519MLKEM768 后量子混合密钥交换。
evidence: live_tested
aliases:
  - legacy-os-custom-openssl
  - custom-openssl-nginx
  - el8-pqc-build
  - nginx-with-openssl
  - nginx-boringssl
  - nginx-aws-lc
lastReviewed: 2026-12-11
translatedFrom: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: boringssl
  - type: related
    target: aws-lc
  - type: related
    target: nginx
  - type: related
    target: apache-httpd
  - type: related
    target: haproxy
  - type: related
    target: almalinux-8
  - type: related
    target: rocky-linux-8
  - type: related
    target: debian-12
  - type: related
    target: ubuntu-24-04
sources:
  - src-nginx-custom-openssl
  - src-apache-mod-ssl-build
  - src-codeit-repo
  - src-getpagespeed-repo
  - src-haproxy-perf-repo
  - src-aws-lc-releases
  - src-boringssl
  - src-nginx-build-cli
  - src-centminmod
  - src-nfpm
  - src-oqs-provider
  - src-angie-webserver
---

## 10 秒快速决策表：按操作系统与服务选型

| 你的系统与服务组合 | 风险最低的生产落地路径 | 快速直达 |
|---|---|---|
| **Ubuntu 22.04 / 24.04 或 Debian 12 + Nginx** | 短期用 Caddy 2.10+（静态 Go）前置终结，或将 OpenSSL 3.5.6 静态编入 `/opt/nginx-pqc` | [生成升级配置](/zh/generator/) · [[nginx-pqc-troubleshooting]] |
| **AlmaLinux / Rocky / RHEL 8–9 + HAProxy** | 直接采用官方 `haproxy-awslc` 隔离包（内置 AWS-LC，不碰系统 `libssl`） | 见下文「隔离软件源」 |
| **AlmaLinux / Rocky / RHEL 8–9 + Nginx / Apache** | 选用 CodeIT / GetPageSpeed 隔离源，或按 `/opt/<service>-pqc` 独立前缀静态编译 | [先运行离线探针摸底](/zh/audit/) |
| **旧系统前方已接 Cloudflare / CDN** | 注意：CDN 边缘 PQC 不代表源站已加密升级，源站需用 `updatetls probe` 单独核验 | [离线审计工作台](/zh/audit/) |

:::claim{level=live_tested source=src-nginx-custom-openssl}
**OVH-PVE 真机四重验证通过（2026-12-12，Debian 12 宿主机默认 OpenSSL `3.0.22`）：** 按本指南将 `nginx/1.28.0` 与 `OpenSSL 3.5.5` 静态编入 `/opt/nginx-pqc` 后实测确认：（1）`nginx -V` 显示 `built with OpenSSL 3.5.5`；（2）`ldd /opt/nginx-pqc/sbin/nginx` 确认**零** `libssl`/`libcrypto` 动态链接；（3）`/proc/<worker-pid>/maps` 确认运行中 worker 进程内存**零**映射系统 `libssl.so.3`；（4）实测成功协商 `X25519MLKEM768`，裸金属 P50 延迟 **0.67 ms**（与 Debian 13 原生零性能差距，详见 [性能基准](/zh/benchmarks/)）。
:::

---

## 为什么存量老系统必须采用「ABI 隔离源」或「独立前缀静态编译」？

在企业生产环境中，大量核心业务仍运行在维护期内的存量 LTS 发行版上——例如 [[almalinux-8]]、[[rocky-linux-8]]、[[rhel-8]]、[[debian-11]]、[[ubuntu-20-04]]（系统默认 OpenSSL `1.1.1` 系列，其中 EL8 安全支持至 2029 年 5 月），以及 [[debian-12]]、[[ubuntu-22-04]]、[[ubuntu-24-04]] 与 RHEL/Rocky/Alma 9.0–9.6（系统默认 OpenSSL `3.0.x`，EL 9.5–9.6 为 `3.2.x`，均无上游默认原生 ML-KEM）。

然而由 NIST FIPS 203（ML-KEM）与经典 X25519 组成的 TLS 1.3 混合密钥交换组 **`X25519MLKEM768`**，必须依赖 **[[openssl-3-5]]（3.5+ / 4.0+）**、**[[aws-lc]]** 或 **[[boringssl]]** 等现代密码库。

:::claim{level=observation source=src-nginx-custom-openssl,src-apache-mod-ssl-build}
两条不可逾越的生产安全红线：
1. **绝不能覆盖系统默认 `/usr/lib*/libssl.so*` 或混加跨代发行版系统源**（例如在 Debian 12 上强行混加 `trixie` 源升级 `libssl3`）：宿主机的 `sshd`、`sudo`、`dnf`/`apt`、`systemd`、`python3` 强绑定原系统 OpenSSL ABI，强行替换极易导致 SSH 失联与包管理器瘫痪；
2. **自编译二进制切勿直接覆盖 `/usr/sbin/nginx` 等系统包路径**：否则下一次例行 `dnf/apt upgrade` 会将其静默回滚为发行版旧构建。自编译应统一安装至 **`/opt/<service>-pqc` 独立前缀**（或用 `nfpm` 打成独立内网包）。
:::

---

## 高频踩坑预警：为什么装了这些常见「最新官方源」依然不支持 ML-KEM？

许多运维人员在老系统上添加了知名软件源、把 Nginx / Apache / HAProxy 升到了最新版本后，配置 `X25519MLKEM768` 依然报错。核心原因在于**该软件源是否在包内自带了隔离的现代密码库**：

| 软件源 / 方案 | Web / 代理版本 | 底层链接的 TLS 密码库 | 在旧系统上支持 `X25519MLKEM768`？ | 原因与排查说明 |
| --- | --- | --- | --- | --- |
| **`nginx.org/packages/mainline`**（F5 官方源） | 最新版 Nginx | **动态链接宿主机系统 `libssl`** | ❌ **不支持** | EL8 上仍链接 `1.1.1k`，Ubuntu 24.04 上仍链接 `3.0.13` |
| **`packages.sury.org` / `ppa:ondrej`**（`nginx-mainline` / `apache2`） | 最新版 Nginx / Apache2 | **默认动态链接宿主机 `libssl3`** | ❌ **不支持** | Debian 12 / Ubuntu 22.04–24.04 标准仓库未替换系统 `libssl3` 为 3.5+ |
| **`haproxy.debian.net` / `ppa:vbernat`** | 最新版 HAProxy 3.2+ | **动态链接宿主机系统 `libssl`** | ❌ **不支持** | 遵循 Debian 打包规范链接系统 OpenSSL 3.0；需改用下方 **HAProxy 官方 `haproxy-awslc` 性能源** |
| **`repo.angie.software`**（Angie 标准二进制源） | 最新版 Angie | **动态链接宿主机系统 `libssl`** | ❌ **不支持** | 需在旧系统上使用 `--with-openssl` 从源码编译 Angie 才能获得 ML-KEM |
| **旧教程编译 `quictls/openssl` 或 `oqs-provider`** | 自编译 | OpenSSL 1.1.1/3.1 分支或过渡插件 | ⚠️ **已过时停更** | `quictls` 在 OpenSSL 3.5 原生支持 QUIC 后已归档且无标准 FIPS 203 ML-KEM；`oqs-provider` 亦已在 OpenSSL ≥ 3.5 上退让给原生实现 |

---

## 免编译捷径：提供高版本 OpenSSL / AWS-LC / BoringSSL 的 RPM 与 DEB 源推荐

如果团队不希望维护编译流水线，而是希望直接通过 `dnf` 或 `apt` 安装现成支持 `X25519MLKEM768` 的软件包，业内目前经过验证的**安全隔离型软件源**主要有以下四类：

| 软件源名称 | 支持发行版（RPM / DEB） | 覆盖组件与隔离包名 | 内置现代密码栈 | 授权与供应链说明 |
| --- | --- | --- | --- | --- |
| **HAProxy 官方 Performance 源** (`haproxy.com`) | • DEB：Ubuntu 22.04 / 24.04、Debian 12<br>• RPM：RHEL / Alma / Rocky / Oracle 9 (`el9`) | `haproxy-awslc`、`awslc-libs`（RPM）、`libssl-awslc`（DEB） | **链接官方并行隔离打包的 [[aws-lc]] 运行时** (`USE_OPENSSL_AWSLC=1`) | **官方免费社区源（首选）**；注：暂未发布 EL8、Ubuntu 20.04 与 Debian 11 包 |
| **CodeIT 签名隔离源** (`repo.codeit.guru`) | • 公开免费：EL 8–10、Ubuntu 22.04 / 24.04、Debian 12<br>• 捐赠者 IP 白名单：Ubuntu 20.04、Debian 11、CentOS 7 | `nginx`、`httpd` / `apache2`、`openssl-quic-libs`（RPM）、`libssl-quic*`（DEB） | **并行隔离安装 OpenSSL 4.0+**（绝不覆盖系统 OpenSSL） | 在维护发行版免费签名访问；EOL 系统（如 20.04 / Debian 11）需服务器 IP 加入捐赠者名单（否则 HTTP 403） |
| **GetPageSpeed ABI 隔离源** (`extras.getpagespeed.com`) | • RPM：EL7–EL10<br>• DEB：Ubuntu 20.04–24.04、Debian 12 | `openssl35`、`nginx` 及丰富动态模块 | **独立目录隔离 OpenSSL 3.5**（如 `/usr/lib64/openssl35/`） | **商业订阅源**；适合重度依赖第三方 Nginx 动态模块的团队 |
| **自带独立密码栈的官方网关源** | 全系 EL8–10、Debian 11–13、Ubuntu 20.04–24.04 | [[envoy]]、[[openlitespeed]]、[[caddy]] | Envoy / OLS 静态内嵌 **[[boringssl]]**；Caddy 为静态 **Go 1.24+** | 上游官方免费源；完全无视宿主机 OpenSSL 与 glibc 限制 |

### 1. HAProxy 官方 `haproxy-awslc` 性能版源（Debian 12 / Ubuntu 22.04–24.04 / EL9 免编译首选）

:::claim{level=official source=src-haproxy-perf-repo}
HAProxy Technologies 官方社区源提供了绑定并行隔离 **[[aws-lc]]** 运行时（`awslc-libs` / `libssl-awslc`）的 `haproxy-awslc` 性能包，既在旧系统上原生支持 `X25519MLKEM768` 且不冲突宿主机 `libssl3`，又消除了 OpenSSL 3.x 在高核数 CPU 上的锁竞争瓶颈。
:::

```bash
# --- Ubuntu 22.04 (jammy) / 24.04 (noble) 或 Debian 12 (bookworm) ---
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://www.haproxy.com/download/haproxy/HAPROXY-key-community.asc \
  | sudo tee /usr/share/keyrings/HAPROXY-key-community.asc >/dev/null

. /etc/os-release
DISTRO_PATH=$([ "$ID" = "debian" ] && echo "debian" || echo "ubuntu")
echo "deb [signed-by=/usr/share/keyrings/HAPROXY-key-community.asc] https://www.haproxy.com/download/haproxy/performance/${DISTRO_PATH}/ha32 ${VERSION_CODENAME} main" \
  | sudo tee /etc/apt/sources.list.d/haproxy-performance.list

sudo apt-get update && sudo apt-get install -y haproxy-awslc
haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

```bash
# --- RHEL / AlmaLinux / Rocky Linux / Oracle Linux 9 (el9, x86_64 & aarch64) ---
sudo dnf install -y dnf-plugins-core
sudo rpm --import https://www.haproxy.com/download/haproxy/HAPROXY-key-community.asc
sudo dnf config-manager --add-repo "https://www.haproxy.com/download/haproxy/performance/rhel/ha32/el9/$(uname -m)"
sudo dnf install -y haproxy-awslc
haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

> **提示**：EL8（AlmaLinux 8 / Rocky 8）、Ubuntu 20.04 与 Debian 11 未包含在官方 `performance` 预编译目录中，请直接使用下文「实战四：HAProxy 静态编译 AWS-LC」。

### 2. CodeIT 并行隔离 RPM / DEB 源（EL 8–10 & Ubuntu 22.04–24.04 & Debian 12）

:::claim{level=official source=src-codeit-repo}
CodeIT 仓库将现代 OpenSSL（`openssl-quic-libs` / `libssl-quic*`，已跟进至 OpenSSL 4.0+ 分支，原生含 ML-KEM 与 QUIC）作为**独立命名库并行安装**在系统 OpenSSL 旁边，系统的 `sshd`、`dnf`、`apt` 不受任何影响。注：EL 8–10、Ubuntu 22.04/24.04 与 Debian 12 可直接免费拉取；已停止官方维护的 EOL 系统（Ubuntu 20.04、Debian 11、CentOS 7）需先向仓库注册服务器出口 IP 白名单（否则索引返回 `HTTP 403`）。
:::

```bash
# 1. 下载 setup 脚本至本地，先通过 --print 预审目标包并人工审阅脚本（避免盲跑 curl | sudo sh）
curl -fsSLO https://repo.codeit.guru/setup
sh ./setup --print
less ./setup

# 2. 审阅确认无误后导入签名仓库
sudo sh ./setup

# 3A. EL8 / EL9 安装链接了隔离 OpenSSL 的 Nginx 或 Apache HTTPD（必须先切换 DNF Module Stream）
sudo dnf module reset -y nginx && sudo dnf module enable -y nginx:codeit-stable
sudo dnf install -y nginx

# （或安装 Apache HTTPD 含 HTTP/2 & HTTP/3 模块）
sudo dnf module reset -y httpd && sudo dnf module enable -y httpd:codeit
sudo dnf install -y httpd mod_ssl mod_http2 mod_http3

# 3B. Debian 11–12 / Ubuntu 20.04–24.04 安装（自动拉取隔离库 libssl-quic*）
sudo apt-get update && sudo apt-get install -y nginx
# （或 sudo apt-get install -y apache2 libapache2-mod-http3）
```

> **第三方源合规建议**：引入任何非发行版官方第三方仓库前，请评估企业供应链白名单要求，并在每次升级后使用 `nginx -V` 或 `updatetls probe` 做握手回归核验。

---

## 自编译四大密码栈选型对比：OpenSSL 3.5 vs AWS-LC vs BoringSSL vs Tongsuo

当团队要求**零外部第三方源依赖、100% 自主可控**时，在旧版 Linux 上自编译静态密码栈是最标准的生产路径。除了上游 OpenSSL 3.5+，还可以直接编译 **[[aws-lc]]** 或 **[[boringssl]]**：

| 维度 | [[openssl-3-5]] (`3.5.6 LTS`) | [[aws-lc]] (`v5.16.0` / FIPS) | [[boringssl]] (Google `main`) | [[tongsuo]] (`8.5.0+`) |
| --- | --- | --- | --- | --- |
| **定位与代表用户** | 通用标准 LTS 基线 | AWS 主导的 BoringSSL 生产分支（CloudFront / HAProxy / Rustls） | Google 主导（Chrome / Cloudflare / Envoy / OpenLiteSpeed） | 国密信创与国际双栈（SM2/TLCP + ML-KEM） |
| **版本号与发版节奏** | 严格语义化版本 + 5 年 LTS | **严格语义化版本 Tag（如 `v5.16.0`）+ FIPS 分支** | **无语义化版本号**（滚动主干，需自行固定 Commit） | 语义化版本 |
| **多核 TLS 握手性能** | 良好（3.5 较 3.0 已优化，但高核仍有锁开销） | **极高（继承 BoringSSL 无锁架构 + 汇编优化）** | **极高（极简无锁状态机）** | 良好 |
| **旧系统编译门槛** | 低（`Make + Perl`，C89/C99） | **低（`CMake ≥ 3.5` + `C++11`，EL8 原生 GCC 8.5 直编，无需 Go）** | **中高（需 `CMake ≥ 3.22` + `Ninja` + `C++17`，EL8 需 `gcc-toolset-12`）** | 低（与 OpenSSL 构建一致） |
| **服务兼容矩阵** | ✅ Nginx / ✅ Apache `mod_ssl` / ✅ HAProxy | ✅ **Nginx** / ✅ **HAProxy (`USE_OPENSSL_AWSLC=1`)** / ❌ Apache `mod_ssl` | ✅ **Nginx** / ✅ **Envoy** / ⚠️ HAProxy（官方更推 AWS-LC）/ ❌ **Apache `mod_ssl` 不兼容** | ✅ Nginx / ✅ Tengine / Angie |

---

## 实战一：Nginx 静态内嵌编译 OpenSSL 3.5.6 LTS（最简通用方案）

[[nginx]] 原生支持 `--with-openssl=<OpenSSL源码目录>` 参数（注意传入的是**未编译的 OpenSSL 源码树路径**）。Nginx 会在构建期间自动产出 `libssl.a` 与 `libcrypto.a` 并**静态焊入 `nginx` 单一可执行文件**。

> **同进程单密码库原则**：静态编译的 Nginx **切勿**通过 `load_module` 加载发行版仓库里动态链接了系统 `libssl.so` 的 `.so` 模块；所有需要的模块请在同一 `./configure` 中一并静态或同源编译，并安装到 `/opt/nginx-pqc` 防止被 `dnf/apt upgrade` 覆盖。

```bash
#!/usr/bin/env bash
set -euo pipefail

OPENSSL_VER="3.5.6"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-openssl"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. 安装构建工具链（推荐在同发行版构建容器中执行）
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y perl-IPC-Cmd perl-Pod-Html perl-FindBin pcre2-devel zlib-devel curl tar gnupg2
else
  sudo apt-get update
  sudo apt-get install -y build-essential perl libpcre2-dev zlib1g-dev curl ca-certificates gnupg
fi

# 2. 拉取官方源码并执行 SHA-256 完整性校验
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "openssl-${OPENSSL_VER}.tar.gz.sha256")  openssl-${OPENSSL_VER}.tar.gz" | sha256sum -c -

curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "openssl-${OPENSSL_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz"

# 3. 静态内嵌 OpenSSL 3.5.6 编译并安装至独立目录 /opt/nginx-pqc
cd "nginx-${NGINX_VER}"
./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-openssl="${BUILD_ROOT}/openssl-${OPENSSL_VER}" \
  --with-openssl-opt="no-tests"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: OpenSSL 3.5.6 已静态内嵌"
```

---

## 实战二：Nginx 静态编译 Google BoringSSL 或 Amazon AWS-LC（高性能 HTTP/3 + PQC）

对于高并发边缘网关与重度 HTTP/3（QUIC）站点，很多架构师更倾向于将 [[nginx]] 静态编译到 **[[aws-lc]]** 或 **[[boringssl]]** 上。编译这两款密码库有 **3 个与 OpenSSL 截然不同的核心要点**：

1. **不能使用 `--with-openssl=`**：该参数仅识别标准 OpenSSL 的 `./config && make` 目录结构；AWS-LC 与 BoringSSL 均采用 **CMake** 构建，必须先独立编译出静态库 `libssl.a` 与 `libcrypto.a`，再通过 `--with-cc-opt` 与 `--with-ld-opt` 传给 Nginx。
2. **必须在 `--with-ld-opt` 末尾显式加上 `-lstdc++ -lpthread -ldl`**：现代 BoringSSL 与 AWS-LC 的 `libssl` 内部采用 **C++** 实现，而 Nginx 是纯 C 程序；若不显式链接 C++ 标准库 `-lstdc++`（且放在 `libssl.a` 之后），静态链接阶段会直接报 `undefined reference to operator new / __gxx_personality_v0`。
3. **默认曲线与配置语法差异**：BoringSSL 与 AWS-LC 在 TLS 1.3 下默认即优先启用 `X25519MLKEM768`。根据上游 `ssl/ssl_key_share.cc` 的 `kNamedGroups` 定义，**BoringSSL 与 AWS-LC 将 P-256 注册为 `prime256v1` / `P-256`（未注册 `secp256r1` 别名）**，且当前 Google BoringSSL 主干仅注册了 `X25519MLKEM768` 与 `MLKEM1024`（未包含 AWS-LC / OpenSSL 3.5 支持的 `SecP256r1MLKEM768`），因此跨三家通用的安全写法为 `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;`。

### 方案 2A：Nginx + AWS-LC `v5.16.0` 静态编译（带正式版本号，兼容 EL8 原生 GCC 8.5）

:::claim{level=official source=src-aws-lc-releases}
根据 AWS-LC `v5.16.0` 上游 `CMakeLists.txt`（`cmake_minimum_required(VERSION 3.5..3.31)` 与 `CMAKE_CXX_STANDARD 11`），AWS-LC 在 AlmaLinux 8 / Rocky 8 / Debian 11 / Ubuntu 20.04 原生工具链上配合 `-DDISABLE_GO=ON` 无需安装 Go 或升级 GCC 即可直接编译。
:::

```bash
#!/usr/bin/env bash
set -euo pipefail

AWSLC_VER="5.16.0"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-awslc"
PREFIX_AWSLC="/opt/aws-lc-static"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. 安装 C/C++ 与 CMake 构建工具链（无需安装 Go）
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y cmake perl pcre2-devel zlib-devel curl tar
else
  sudo apt-get update
  sudo apt-get install -y build-essential cmake perl libpcre2-dev zlib1g-dev curl ca-certificates
fi

# 2. 编译静态版 AWS-LC（仅生成 libssl.a 与 libcrypto.a）
curl -fsSL -o "aws-lc-${AWSLC_VER}.tar.gz" "https://github.com/aws/aws-lc/archive/refs/tags/v${AWSLC_VER}.tar.gz"
tar -xzf "aws-lc-${AWSLC_VER}.tar.gz"
cmake -B "aws-lc-${AWSLC_VER}/build" -S "aws-lc-${AWSLC_VER}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DDISABLE_GO=ON \
  -DCMAKE_INSTALL_PREFIX="$PREFIX_AWSLC"
cmake --build "aws-lc-${AWSLC_VER}/build" --parallel "$(nproc)"
sudo cmake --install "aws-lc-${AWSLC_VER}/build"

AWSLC_LIB="${PREFIX_AWSLC}/lib64"
[ -d "$AWSLC_LIB" ] || AWSLC_LIB="${PREFIX_AWSLC}/lib"

# 3. 将 AWS-LC 静态归档 (.a) 与 -lstdc++ 链入 Nginx
curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz" && cd "nginx-${NGINX_VER}"

./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-cc-opt="-I${PREFIX_AWSLC}/include" \
  --with-ld-opt="-L${AWSLC_LIB} ${AWSLC_LIB}/libssl.a ${AWSLC_LIB}/libcrypto.a -lstdc++ -lpthread -ldl"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: AWS-LC 已完全静态内嵌"
```

### 方案 2B：Nginx + Google BoringSSL 静态编译（Chrome / Cloudflare 同源栈）

> **构建前置条件**：[[boringssl]] 主干要求 **`CMake ≥ 3.22`** 与 **`C++17`（建议 GCC ≥ 10）**。AlmaLinux 8 / Rocky 8 AppStream 已自带 CMake 3.26，只需启用 `gcc-toolset-12`；Debian 11 / Ubuntu 20.04 因系统自带 CMake 低于 3.22，建议优先选用上方 **方案 2A（AWS-LC）** 或在构建容器中编译。由于 BoringSSL 不发语义化 Release，生产构建务必通过 `BORINGSSL_COMMIT` 固定经审计的提交哈希。

```bash
#!/usr/bin/env bash
set -euo pipefail

# 固定经核验的 BoringSSL main 提交哈希以保证可复现构建（可按需更新至最新上游提交）
BORINGSSL_COMMIT="d6467d0883ec51ec0a1f91736b0fb45c7ae8268f"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-boringssl"
PREFIX_BSSL="/opt/boringssl-static"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. 安装 CMake (>=3.22)、Ninja 与 C++17 工具链（EL8 自动安装并启用 gcc-toolset-12）
if [ -f /etc/redhat-release ]; then
  sudo dnf install -y epel-release
  sudo dnf install -y gcc-toolset-12 gcc gcc-c++ cmake ninja-build git perl pcre2-devel zlib-devel curl tar
  if [ -f /opt/rh/gcc-toolset-12/enable ]; then
    # shellcheck disable=SC1091
    . /opt/rh/gcc-toolset-12/enable
  fi
else
  sudo apt-get update
  sudo apt-get install -y build-essential cmake ninja-build git perl libpcre2-dev zlib1g-dev curl ca-certificates
fi

# 2. 拉取指定 Commit 的 BoringSSL 并编译静态库 (.a)
git init boringssl && cd boringssl
git remote add origin https://github.com/google/boringssl.git
git fetch --depth 1 origin "$BORINGSSL_COMMIT"
git checkout FETCH_HEAD

cmake -GNinja -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DCMAKE_INSTALL_PREFIX="$PREFIX_BSSL"
ninja -C build
sudo cmake --install build
cd "$BUILD_ROOT"

BSSL_LIB="${PREFIX_BSSL}/lib64"
[ -d "$BSSL_LIB" ] || BSSL_LIB="${PREFIX_BSSL}/lib"

# 3. 编译静态链接 BoringSSL 的 Nginx（必须附加 -lstdc++ 解析 BoringSSL C++ 符号）
curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz" && cd "nginx-${NGINX_VER}"

./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-cc-opt="-I${PREFIX_BSSL}/include" \
  --with-ld-opt="-L${BSSL_LIB} ${BSSL_LIB}/libssl.a ${BSSL_LIB}/libcrypto.a -lstdc++ -lpthread -ldl"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: BoringSSL 已完全静态内嵌"
```

在 `/opt/nginx-pqc/conf/conf.d/pqc-tls.conf`（并在 `/opt/nginx-pqc/conf/nginx.conf` 的 `http {}` 段 `include conf.d/*.conf;`）中启用混合后量子密钥交换（同时兼容 OpenSSL 3.5、AWS-LC 与 BoringSSL）：

```nginx
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;

log_format pqc_audit '$remote_addr [$time_local] "$request" $status '
                     'proto=$ssl_protocol cipher=$ssl_cipher group=$ssl_curve';
```

---

## 实战三：Apache HTTPD (`mod_ssl`) 静态内嵌 OpenSSL 3.5.6 与同 SONAME 劫持避坑

> **重要兼容性边界**：[[apache-httpd]] 的 `mod_ssl` 深度依赖标准 OpenSSL 专有 API，**不支持编译在 BoringSSL 或 AWS-LC 上**；在旧系统上为 Apache 自编译启用后量子 TLS，请统一使用 **OpenSSL 3.5.6 LTS 静态内嵌方案**（或选用上文 CodeIT 隔离软件源）。

### 1. 两大致命陷阱：同 SONAME `libcrypto.so.3` 劫持与双 OpenSSL 崩溃

1. **Ubuntu 22.04/24.04、Debian 12 与 RHEL/Rocky/Alma 9 上的「同 SONAME 静默劫持」**：
   - 系统自带的 OpenSSL 3.0 与 OpenSSL 3.5 动态库拥有**完全相同的 SONAME（`libcrypto.so.3` / `libssl.so.3`）**。若仅用动态 `RPATH` 编译 `mod_ssl.so`，`httpd` 启动时先通过发行版 `libaprutil-1.so` 将 `/usr/lib*/libcrypto.so.3`（3.0.x）载入进程，glibc 会判定该 SONAME 已满足而**直接忽略 `mod_ssl.so` 的 `DT_RUNPATH`（`/opt/openssl-3.5`）**，导致 `X25519MLKEM768` 启动失败或静默退化。
2. **AlmaLinux 8 / Debian 11 / Ubuntu 20.04 上的「同进程双 OpenSSL 符号冲突（Segfault）」**：
   - 同进程内混用链接了 `libcrypto.so.1.1` 的 `mod_php` / `mod_curl` 会引发崩溃。PHP 务必改走 **`php-fpm`（`mod_proxy_fcgi`）** 独立进程通信。

### 2. 静态内嵌 `mod_ssl` + OpenSSL 3.5.6 完整构建脚本

将 OpenSSL 3.5.6 以 `no-shared -fPIC` 编译为纯静态库（`/opt/openssl-3.5-static`），并通过 `--enable-ssl-staticlib-deps --enable-mods-static=ssl` 直接静态焊入 `/opt/httpd-pqc/bin/httpd`：

```bash
#!/usr/bin/env bash
set -euo pipefail

OPENSSL_VER="3.5.6"
HTTPD_VER="2.4.67"
PREFIX_SSL="/opt/openssl-3.5-static"
PREFIX_HTTPD="/opt/httpd-pqc"
mkdir -p /usr/local/src/pqc-httpd && cd /usr/local/src/pqc-httpd

# 1. 安装构建工具链及 APR / Expat / PCRE2 / nghttp2 (HTTP/2) 头文件
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y perl-IPC-Cmd perl-Pod-Html perl-FindBin apr-devel apr-util-devel \
    expat-devel pcre2-devel nghttp2-devel zlib-devel curl tar
else
  sudo apt-get update
  sudo apt-get install -y build-essential perl libapr1-dev libaprutil1-dev \
    libexpat1-dev libpcre2-dev libnghttp2-dev zlib1g-dev curl ca-certificates
fi

# 2. 编译静态 PIC 版 OpenSSL 3.5.6 至 /opt/openssl-3.5-static（仅产 .a，无同 SONAME 干扰）
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "openssl-${OPENSSL_VER}.tar.gz.sha256")  openssl-${OPENSSL_VER}.tar.gz" | sha256sum -c -
tar -xzf "openssl-${OPENSSL_VER}.tar.gz" && cd "openssl-${OPENSSL_VER}"
./Configure --prefix="$PREFIX_SSL" --openssldir="$PREFIX_SSL" no-shared -fPIC zlib no-tests
make -j"$(nproc)" && sudo make install_sw

# 3. 静态内嵌 mod_ssl + OpenSSL 3.5.6 编译 Apache HTTPD 2.4
cd /usr/local/src/pqc-httpd
curl -fsSLO "https://archive.apache.org/dist/httpd/httpd-${HTTPD_VER}.tar.gz"
curl -fsSLO "https://archive.apache.org/dist/httpd/httpd-${HTTPD_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "httpd-${HTTPD_VER}.tar.gz.sha256")  httpd-${HTTPD_VER}.tar.gz" | sha256sum -c -
tar -xzf "httpd-${HTTPD_VER}.tar.gz" && cd "httpd-${HTTPD_VER}"

./configure \
  --prefix="$PREFIX_HTTPD" \
  --enable-so --enable-ssl \
  --with-ssl="$PREFIX_SSL" \
  --enable-ssl-staticlib-deps \
  --enable-mods-static=ssl \
  --enable-http2 --enable-rewrite --enable-proxy --enable-proxy-fcgi \
  --with-mpm=event

make -j"$(nproc)" && sudo make install
test -f "${PREFIX_HTTPD}/modules/mod_http2.so"
grep -q 'conf/extra/pqc-ssl.conf' "${PREFIX_HTTPD}/conf/httpd.conf" \
  || echo 'Include conf/extra/pqc-ssl.conf' | sudo tee -a "${PREFIX_HTTPD}/conf/httpd.conf" >/dev/null

# 4. 使用 readelf 安全自检（不执行二进制），确保 httpd 与模块均未引用系统 .so.1.1 或 .so.3
readelf -d /opt/httpd-pqc/bin/httpd | grep -E 'NEEDED.*lib(ssl|crypto)\.so' && exit 1 || echo "OK: httpd 已静态内嵌 OpenSSL 3.5.6"
```

在已被 `httpd.conf` 显式引入的 `/opt/httpd-pqc/conf/extra/pqc-ssl.conf` 中启用混合后量子密钥交换：

```apache
SSLProtocol             -all +TLSv1.3 +TLSv1.2
SSLOpenSSLConfCmd       Groups X25519MLKEM768:X25519:secp256r1:secp384r1
```

---

## 实战四：HAProxy 3.2.28+ 静态编译 AWS-LC (`USE_OPENSSL_AWSLC=1`) 或隔离绑定 OpenSSL 3.5.6

在未覆盖官方 `haproxy-awslc` 软件源的系统（如 **AlmaLinux 8 / Rocky 8 / Ubuntu 20.04 / Debian 11**）上，推荐直接使用 HAProxy Makefile 原生支持的 **`USE_OPENSSL_AWSLC=1`** 静态链接 **[[aws-lc]]**（亦可选择绑定 `/opt/openssl-3.5`，注意联合开启 `USE_QUIC=1` 时须使用 **HAProxy ≥ 3.2.3**，并定期跟进 3.2 分支最新安全补丁号）。

> **静态链接关键细节**：HAProxy 的 `Makefile` 在启用 `USE_OPENSSL_AWSLC=1` 时默认只追加 `-lssl -lcrypto`；当链接静态 `libssl.a` 时，必须通过 **`ADDLIB="-lstdc++"`** 传入 C++ 标准库以解析 AWS-LC 内部符号。

```bash
#!/usr/bin/env bash
set -euo pipefail

AWSLC_VER="5.16.0"
HAPROXY_VER="3.2.28"
PREFIX_AWSLC="/opt/aws-lc-static"
PREFIX_HAPROXY="/opt/haproxy-pqc"
mkdir -p /usr/local/src/pqc-haproxy-awslc && cd /usr/local/src/pqc-haproxy-awslc

# 1. 若尚未构建 /opt/aws-lc-static，先编译静态版 AWS-LC v5.16.0
if [ ! -d "${PREFIX_AWSLC}/include/openssl" ]; then
  if [ -f /etc/redhat-release ]; then
    sudo dnf groupinstall -y "Development Tools"
    sudo dnf install -y cmake perl pcre2-devel zlib-devel curl tar
  else
    sudo apt-get update
    sudo apt-get install -y build-essential cmake perl libpcre2-dev zlib1g-dev curl ca-certificates
  fi
  curl -fsSL -o "aws-lc-${AWSLC_VER}.tar.gz" "https://github.com/aws/aws-lc/archive/refs/tags/v${AWSLC_VER}.tar.gz"
  tar -xzf "aws-lc-${AWSLC_VER}.tar.gz"
  cmake -B "aws-lc-${AWSLC_VER}/build" -S "aws-lc-${AWSLC_VER}" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DDISABLE_GO=ON \
    -DCMAKE_INSTALL_PREFIX="$PREFIX_AWSLC"
  cmake --build "aws-lc-${AWSLC_VER}/build" --parallel "$(nproc)"
  sudo cmake --install "aws-lc-${AWSLC_VER}/build"
fi

AWSLC_LIB="${PREFIX_AWSLC}/lib64"
[ -d "$AWSLC_LIB" ] || AWSLC_LIB="${PREFIX_AWSLC}/lib"

# 2. 拉取并校验 HAProxy 3.2.28，启用 USE_OPENSSL_AWSLC=1 + ADDLIB="-lstdc++" 静态编译
curl -fsSLO "https://www.haproxy.org/download/3.2/src/haproxy-${HAPROXY_VER}.tar.gz"
curl -fsSLO "https://www.haproxy.org/download/3.2/src/haproxy-${HAPROXY_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "haproxy-${HAPROXY_VER}.tar.gz.sha256")  haproxy-${HAPROXY_VER}.tar.gz" | sha256sum -c -
tar -xzf "haproxy-${HAPROXY_VER}.tar.gz" && cd "haproxy-${HAPROXY_VER}"

make -j"$(nproc)" TARGET=linux-glibc \
  USE_OPENSSL_AWSLC=1 \
  USE_QUIC=1 \
  USE_PCRE2=1 USE_PCRE2_JIT=1 \
  USE_ZLIB=1 \
  SSL_INC="${PREFIX_AWSLC}/include" \
  SSL_LIB="$AWSLC_LIB" \
  ADDLIB="-lstdc++"

sudo make install PREFIX="$PREFIX_HAPROXY"
"${PREFIX_HAPROXY}/sbin/haproxy" -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

在 `/etc/haproxy/haproxy.cfg` 的 `global` 段配置混合后量子曲线组并执行预检：

```ini title="/etc/haproxy/haproxy.cfg"
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1:secp384r1
```

```bash
/opt/haproxy-pqc/sbin/haproxy -c -f /etc/haproxy/haproxy.cfg
```

---

## 生产级进阶：构建容器 + `nfpm` 封包分发与开源工具矩阵

为了避免在生产机上安装 `gcc` / `cmake`，推荐在同版本发行版容器中完成构建后通过 **`goreleaser/nfpm`** 封包成内网标准 `.rpm` / `.deb` 分发：

:::claim{level=official source=src-nfpm,src-nginx-build-cli,src-centminmod}
借助成熟开源项目可以大幅降低多密码栈编译与后续 CVE 跟进成本：
- **[`cubicdaiya/nginx-build`](https://github.com/cubicdaiya/nginx-build)**：Go 编写的自动化构建器，支持一行命令拉取指定版本 Nginx、OpenSSL 3.5+ 或 BoringSSL 并完成静态编译。
- **[`goreleaser/nfpm`](https://github.com/goreleaser/nfpm)**：仅需一份 `nfpm.yaml` 即可把 `/opt/nginx-pqc` 或 `/opt/haproxy-pqc` 连同独立 systemd unit 一键封包为 `.rpm` 与 `.deb`，避免与系统包路径冲突。
- **[`centminmod/centminmod`](https://github.com/centminmod/centminmod)**：面向 EL8 / EL9 的开源自动化 LEMP 栈，内置 OpenSSL 3.5+、[[aws-lc]] 与 [[boringssl]] 切换编译支持。
- **[`webserver-llc/angie`](https://github.com/webserver-llc/angie)**：原 Nginx 核心团队维护的开源分支，可搭配 `--with-openssl` 或 AWS-LC 静态编译获得更细粒度的后量子握手指标导出。
:::

---

## 上线验收：使用 UpdateTLS 离线探针三层精准核验

传统漏洞扫描器只读取宿主机的 `rpm -q openssl` 或 `/usr/bin/openssl version`，极易把「在 AlmaLinux 8 上使用了隔离软件源或静态编译了 OpenSSL 3.5 / AWS-LC / BoringSSL」的节点误判为不支持后量子。

**UpdateTLS 离线探针（v2.16.0+）提供三层独立取证，彻底消除误报**：
1. **隔离软件包识别（`package_db`）**：不仅识别系统包，还原生识别 `haproxy-awslc`、`openssl-quic-libs` / `libssl-quic*`（CodeIT）、`openssl35`（GetPageSpeed）等并行隔离包；
2. **进程二进制与运行时内存识别（`binary_capability`）**：直接检测监听进程 `/proc/<pid>/exe` ELF `.rodata` 中的静态 **OpenSSL 3.5+ / AWS-LC / BoringSSL** 多重特征，以及 `/proc/<pid>/maps` 中实际映射的隔离 `.so` 版本；
3. **本机回环真实握手验证（`Observed Live`）**：在本地 `127.0.0.1` 发起真实 TLS 1.3 `X25519MLKEM768` 握手取证。

```bash
# 方式 A：生产与严格合规环境推荐（预先从 GitHub Releases 下载并核验 SHA256SUMS 后的静态单二进制）
./updatetls probe --target 'https://127.0.0.1:443?sni=example.com' --out ./pqc-verify

# 方式 B：先下载审阅引导脚本再执行（probe.sh 内部会在运行二进制前对发行包强制校验 SHA256SUMS）
curl -fsSLO https://updatetls.com/probe.sh && less ./probe.sh && sh ./probe.sh
```

## OVH-PVE 真机实测对照记录（2026-12-13）

- **Rocky Linux 9.9 同机对照**：在同一台 KVM 虚拟机上，受系统 `DEFAULT` crypto-policy 约束的 `httpd (443)`、`MariaDB (3306)`、`Valkey 8.1.12 (6380)` 均仅协商 **`X25519`**；而使用 `--with-openssl=openssl-3.5.0` 静态编译的 `nginx/1.28.0 (8443)` 与独立二进制 `caddy 2.11.9 (9443)` 完全绕过系统策略，均实测协商 **`X25519MLKEM768`**，且探针准确输出 `hint:openssl-static-with-mlkem:3.5.0`。
- **Debian 12（OpenSSL 3.0.22）+ Caddy 2.11.9**：系统 OpenSSL 3.0 判定为 `classical_only`，但同机 `caddy (443)` 独立通过 Go 1.26 标准库实测协商 **`X25519MLKEM768`**。
- **macOS 14.8.9 (`darwin/amd64`)**：系统默认 `LibreSSL 3.3.6` 判定 `classical_only`，但内置 `OpenSSH 9.9p2`（`22`）已实测通告 **`sntrup761x25519-sha512`**。
