#!/bin/sh
# Builds itlwm-eapd (hostap EAP peer + static OpenSSL). Output: eapd/build/itlwm-eapd
set -e
cd "$(dirname "$0")"
HOSTAP_REF=hostap_2_11
OPENSSL_REF=openssl-3.0.15
ARCH=${ARCH:-x86_64}
B="$PWD/build"
mkdir -p "$B"

[ -d "$B/hostap" ]  || git clone --depth 1 --branch "$HOSTAP_REF"  https://git.w1.fi/hostap.git "$B/hostap"
[ -d "$B/openssl" ] || git clone --depth 1 --branch "$OPENSSL_REF" https://github.com/openssl/openssl.git "$B/openssl"

if [ ! -f "$B/ossl/lib/libssl.a" ]; then
    (cd "$B/openssl" && ./Configure darwin64-$ARCH-cc no-shared no-tests --prefix="$B/ossl" -mmacosx-version-min=10.15 \
        && make -j"$(sysctl -n hw.ncpu)" build_libs && make install_dev)
fi

H="$B/hostap/src"
CFLAGS="-O2 -arch $ARCH -mmacosx-version-min=10.15 -Wall -Wno-deprecated-declarations \
  -Wno-unused-parameter -Wno-sign-compare -Wno-pointer-sign -Wno-unused-function \
  -I. -I$H -I$H/utils -I$H/common -I$B/ossl/include \
  -DCONFIG_OS_UNIX -DCONFIG_ELOOP_POLL -DCONFIG_DEBUG_FILE -DCONFIG_NO_WPA_MSG \
  -DIEEE8021X_EAPOL -DEAP_PEAP -DEAP_TTLS -DEAP_MSCHAPv2 -DEAP_TLS -DEAP_MD5 -DEAP_GTC \
  -DEAP_TLS_OPENSSL -DCONFIG_SHA256 -DCONFIG_NO_RANDOM_POOL"
SRCS="eapd.c ../ClientKit/Api.c $B/hostap/wpa_supplicant/eap_register.c
  $H/utils/common.c $H/utils/os_unix.c $H/utils/eloop.c $H/utils/wpabuf.c
  $H/utils/wpa_debug.c $H/utils/base64.c $H/utils/ip_addr.c
  $H/eapol_supp/eapol_supp_sm.c
  $H/eap_peer/eap.c $H/eap_peer/eap_methods.c $H/eap_peer/eap_tls.c
  $H/eap_peer/eap_tls_common.c $H/eap_peer/eap_peap.c $H/eap_peer/eap_ttls.c
  $H/eap_peer/eap_mschapv2.c $H/eap_peer/mschapv2.c $H/eap_peer/eap_md5.c
  $H/eap_peer/eap_gtc.c
  $H/eap_common/eap_common.c $H/eap_common/eap_peap_common.c $H/eap_common/chap.c
  $H/crypto/tls_openssl.c $H/crypto/crypto_openssl.c $H/crypto/ms_funcs.c
  $H/crypto/md4-internal.c $H/crypto/des-internal.c
  $H/crypto/sha1-prf.c $H/crypto/sha256-prf.c $H/crypto/sha1-tlsprf.c $H/crypto/sha256-tlsprf.c
  $EXTRA_SRCS"
mkdir -p "$B/obj"
OBJS=""
for f in $SRCS; do
    o="$B/obj/$(echo "$f" | tr '/.' '__').o"
    # OpenSSL 3 keeps MD4/DES in its legacy provider, which a static build cannot load:
    # MSCHAPv2 uses hostap's own MD4/DES, so rename OpenSSL's copies out of the way.
    case "$f" in
        */crypto_openssl.c) X="-Dmd4_vector=ossl_md4_vector -Ddes_encrypt=ossl_des_encrypt" ;;
        *) X="" ;;
    esac
    cc $CFLAGS $X -DTLS_DEFAULT_CIPHERS='"DEFAULT:!EXP:!LOW"' -c "$f" -o "$o"
    OBJS="$OBJS $o"
done
cc -arch $ARCH -mmacosx-version-min=10.15 -o "$B/itlwm-eapd" $OBJS -L"$B/ossl/lib" -lssl -lcrypto \
    -framework IOKit -framework CoreFoundation
echo "built $B/itlwm-eapd"
