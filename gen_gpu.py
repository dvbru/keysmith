#!/usr/bin/env python3
"""GPU-генератор Bitcoin-адресов (CUDA, полный random) — порт gen.py.

Умножение k*G выполняется на видеокарте (PyCUDA), хеширование и кодировка —
на CPU (hashlib). Каждый приватный ключ — независимый os.urandom.

Типы адресов (-t, через запятую, порядок задаёт колонки файла):
    pkh_c  — P2PKH compressed   (1..., сжатый ключ)
    pkh_u  — P2PKH uncompressed (1..., полный ключ)
    psh_c  — P2SH compressed    (3..., сжатый ключ)
    psh_u  — P2SH uncompressed  (3..., полный ключ)
    b32    — P2WPKH bech32      (bc1..., только сжатый ключ)
Без -t пишутся 4 legacy-типа (bech32 не входит).

WIF (-w): c — только compressed [по умолчанию], u — uncompressed,
both — оба, none — без WIF.

Диапазон ключей (--bits): ключи равномерно из интервала по битам.
    --bits N     — ключи ровно с N значащими битами: [2^(N-1), 2^N - 1]
    --bits A-B   — биты от A до B включительно: [2^(A-1), 2^B - 1]
    без --bits   — весь диапазон [1, N-1], как раньше.
Ключи по-прежнему берутся из os.urandom, но отбраковываются вне диапазона;
генерация остаётся равномерной внутри интервала. Удобно для диапазонных
задач (например, puzzle-транзакции с публичным вознаграждением).

Требования: NVIDIA GPU + драйвер CUDA, пакеты: pip install pycuda numpy

Запуск:
    python3 gen_gpu.py <кол-во> [-t типы] [-w c|u|both|none] [-b пакет]
                      [--bits N|A-B] [-o файл] [-s МБ] [--no-priv]
                      [-j процессов]

    --no-priv — не писать колонку priv_hex (приватный ключ тогда
                можно восстановить только из WIF; при -w none ключи
                будут утеряны)
    -j — число процессов кодирования [по умолчанию: ядра-1, до 16];
         пул включается для объёмов от 100000 ключей
    -s — максимальный размер одного выходного файла в МБ [по умолчанию: 0,
         без разбивки]; при превышении файл закрывается и открывается
         следующий с номером: -o test.txt -> test1.txt, test2.txt, ...

Примеры:
    python3 gen_gpu.py 10000000 -t pkh_u,pkh_c -o out
    python3 gen_gpu.py 100000000 -t pkh_c -b 524288 -s 1024 -o out
    python3 gen_gpu.py 1000000 --bits 60 -t pkh_c -o bit60
    python3 gen_gpu.py 10000000 --bits 55-70 -t pkh_c,b32 -w c -o range
"""
import os, sys, hashlib, time
import threading, queue
from collections import deque
import concurrent.futures as cf
import warnings
import numpy as np

warnings.filterwarnings('ignore', message=r'The CUDA compiler succeeded')

# ==================== CUDA-ядро ====================
KERNEL_SRC = r"""
#define C_MOD 0x1000003D1ULL
typedef unsigned long long u64;
typedef long long s64;

__constant__ u64 GT[4112];       /* wNAF(w=3): 2^i*(2j+1)*G, j=0..1,
                                    i=0..256; на точку 8 u64 (x4+y4) */
__constant__ u64 P_LIMBS[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
                               0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};

__device__ __forceinline__ u64 adc64(u64 a, u64 b, u64 &c){
    u64 s = a + b; u64 c1 = (s < a) ? 1u : 0u;
    s += c; u64 c2 = (s < c) ? 1u : 0u;
    c = c1 + c2; return s;
}
__device__ __forceinline__ u64 sbb64(u64 a, u64 b, u64 &br){
    u64 d = a - b; u64 b1 = (a < b) ? 1u : 0u;
    u64 d2 = d - br; u64 b2 = (d < br) ? 1u : 0u;
    br = b1 + b2; return d2;
}
__device__ bool cmp_ge_p(const u64 r[4]){
    for(int i = 3; i >= 0; i--){ if(r[i] != P_LIMBS[i]) return r[i] > P_LIMBS[i]; }
    return true;
}
/* r += extra*(2^256 - C_MOD): гашение переполнения — приведение mod P */
__device__ void fold256(u64 r[4], u64 extra){
    while(extra){
        u64 lo = extra * C_MOD, hi = __umul64hi(extra, C_MOD);
        u64 c = 0;
        r[0] = adc64(r[0], lo, c);
        #pragma unroll
        for(int i = 1; i < 4; i++) r[i] = adc64(r[i], 0ULL, c);
        extra = hi + c;
    }
}
__device__ void fsub_p(u64 r[4]){          /* r -= P (r >= P) */
    u64 br = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++) r[i] = sbb64(r[i], P_LIMBS[i], br);
}
__device__ void fadd(u64 r[4], const u64 a[4], const u64 b[4]){
    u64 c = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++) r[i] = adc64(a[i], b[i], c);
    if(c) fold256(r, c);
    if(cmp_ge_p(r)) fsub_p(r);
}
__device__ void fsub(u64 r[4], const u64 a[4], const u64 b[4]){
    u64 t[4], br = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++) t[i] = sbb64(a[i], b[i], br);
    if(br){
        u64 c = 0;
        #pragma unroll
        for(int i = 0; i < 4; i++) t[i] = adc64(t[i], P_LIMBS[i], c);
    }
    #pragma unroll
    for(int i = 0; i < 4; i++) r[i] = t[i];
}
__device__ void mul_wide(const u64 a[4], const u64 b[4], u64 w[8]){
    #pragma unroll
    for(int i = 0; i < 8; i++) w[i] = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++){
        u64 carry = 0;
        #pragma unroll
        for(int j = 0; j < 4; j++){
            u64 lo = a[i] * b[j], hi = __umul64hi(a[i], b[j]);
            u64 t = w[i+j] + lo; u64 c1 = (t < w[i+j]) ? 1u : 0u;
            u64 t2 = t + carry;  u64 c2 = (t2 < t) ? 1u : 0u;
            w[i+j] = t2;
            carry = hi + c1 + c2;
        }
        w[i+4] = carry;
    }
}
__device__ void reduce256(u64 r[4], const u64 w[8]){
    u64 t[5], carry = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++){
        u64 lo = w[4+i] * C_MOD, hi = __umul64hi(w[4+i], C_MOD);
        u64 s = lo + carry; u64 c1 = (s < lo) ? 1u : 0u;
        t[i] = s; carry = hi + c1;
    }
    t[4] = carry;
    u64 c = 0;
    #pragma unroll
    for(int i = 0; i < 4; i++) r[i] = adc64(w[i], t[i], c);
    fold256(r, t[4] + c);
    if(cmp_ge_p(r)) fsub_p(r);
}
__device__ void fmul(u64 r[4], const u64 a[4], const u64 b[4]){
    u64 w[8]; mul_wide(a, b, w); reduce256(r, w);
}
/* инверсия Ферма: a^(P-2) */
__device__ void finv(u64 r[4], const u64 a[4]){
    u64 e[4] = {0xFFFFFFFEFFFFFC2DULL, 0xFFFFFFFFFFFFFFFFULL,   /* P-2 */
                0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    u64 acc[4] = {1, 0, 0, 0}, base[4];
    #pragma unroll
    for(int i = 0; i < 4; i++) base[i] = a[i];
    for(int i = 255; i >= 0; i--){
        fmul(acc, acc, acc);
        if((e[i>>6] >> (i & 63)) & 1ULL) fmul(acc, acc, base);
    }
    #pragma unroll
    for(int i = 0; i < 4; i++) r[i] = acc[i];
}
/* смешанное сложение: якобианова (X1,Y1,Z1) + аффинная (x2,y2) */
__device__ void jadd_aff(u64 X3[4], u64 Y3[4], u64 Z3[4],
                         const u64 X1[4], const u64 Y1[4], const u64 Z1[4],
                         const u64 x2[4], const u64 y2[4]){
    u64 ZZ[4], U2[4], S2[4], H[4], rr[4], HH[4], HHH[4], V[4], t1[4], t2[4], Xr[4], Yr[4];
    fmul(ZZ, Z1, Z1);
    fmul(U2, x2, ZZ);
    fmul(S2, y2, ZZ); fmul(S2, S2, Z1);
    fsub(H, U2, X1);
    fsub(rr, S2, Y1);
    fmul(HH, H, H); fmul(HHH, HH, H);
    fmul(V, X1, HH);
    fadd(t1, V, V); fadd(t1, t1, HHH);
    fmul(Xr, rr, rr); fsub(Xr, Xr, t1);
    fsub(t2, V, Xr);
    fmul(Yr, rr, t2);
    fmul(t2, Y1, HHH);
    fsub(Yr, Yr, t2);
    fmul(Z3, H, Z1);
    #pragma unroll
    for(int i = 0; i < 4; i++){ X3[i] = Xr[i]; Y3[i] = Yr[i]; }
}
/* k*G для каждого потока: wNAF(w=3) — цифры 0, +/-1, +/-3, в среднем ~64
   сложения точек вместо ~128 в бинарном виде. Таблица 2^i*(2j+1)*G,
   j=0..1, i=0..256. Нормализация X/Z^2, Y/Z^3. */
extern "C" __global__ void ec_kernel(const u64 *keys, u64 *out, int n){
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if(tid >= n) return;
    const u64 *kp = keys + (size_t)tid * 4;
    u64 k[4] = {kp[0], kp[1], kp[2], kp[3]};
    if((k[0] | k[1] | k[2] | k[3]) == 0){
        #pragma unroll
        for(int q = 0; q < 8; q++) out[(size_t)tid*8 + q] = 0;
        return;
    }
    u64 X[4], Y[4], Z[4];
    bool started = false;
    int i = 0;
    while((k[0] | k[1] | k[2] | k[3]) && i < 257){
        if(k[0] & 1ULL){
            s64 d = (s64)(k[0] & 7ULL);
            if(d >= 4) d -= 8;
            if(d >= 0){                          /* k -= d */
                u64 br = 0;
                k[0] = sbb64(k[0], (u64)d, br);
                k[1] = sbb64(k[1], 0ULL, br);
                k[2] = sbb64(k[2], 0ULL, br);
                k[3] = sbb64(k[3], 0ULL, br);
            } else {                             /* k += (-d) */
                u64 c = 0, ad = (u64)(-d);
                k[0] = adc64(k[0], ad, c);
                k[1] = adc64(k[1], 0ULL, c);
                k[2] = adc64(k[2], 0ULL, c);
                k[3] = adc64(k[3], 0ULL, c);
            }
            int j = (int)((d >= 0 ? d : -d) >> 1);
            const u64 *gp = GT + (size_t)(i * 2 + j) * 8;
            u64 y2[4];
            if(d < 0){                           /* -y2 = P - y2 */
                u64 br = 0;
                y2[0] = sbb64(P_LIMBS[0], gp[4], br);
                y2[1] = sbb64(P_LIMBS[1], gp[5], br);
                y2[2] = sbb64(P_LIMBS[2], gp[6], br);
                y2[3] = sbb64(P_LIMBS[3], gp[7], br);
            } else {
                y2[0] = gp[4]; y2[1] = gp[5];
                y2[2] = gp[6]; y2[3] = gp[7];
            }
            if(!started){
                X[0]=gp[0]; X[1]=gp[1]; X[2]=gp[2]; X[3]=gp[3];
                Y[0]=y2[0]; Y[1]=y2[1]; Y[2]=y2[2]; Y[3]=y2[3];
                Z[0]=1; Z[1]=0; Z[2]=0; Z[3]=0;
                started = true;
            } else {
                u64 X3[4], Y3[4], Z3[4];
                jadd_aff(X3, Y3, Z3, X, Y, Z, gp, y2);
                X[0]=X3[0]; X[1]=X3[1]; X[2]=X3[2]; X[3]=X3[3];
                Y[0]=Y3[0]; Y[1]=Y3[1]; Y[2]=Y3[2]; Y[3]=Y3[3];
                Z[0]=Z3[0]; Z[1]=Z3[1]; Z[2]=Z3[2]; Z[3]=Z3[3];
            }
        }
        k[0] = (k[0] >> 1) | (k[1] << 63);
        k[1] = (k[1] >> 1) | (k[2] << 63);
        k[2] = (k[2] >> 1) | (k[3] << 63);
        k[3] >>= 1;
        i++;
    }
    u64 zi[4], zi2[4], zi3[4], xr[4], yr[4];
    finv(zi, Z);
    fmul(zi2, zi, zi);
    fmul(zi3, zi2, zi);
    fmul(xr, X, zi2);
    fmul(yr, Y, zi3);
    u64 *op = out + (size_t)tid * 8;
    #pragma unroll
    for(int q = 0; q < 4; q++){ op[q] = xr[q]; op[4+q] = yr[q]; }
}
"""

# ==================== CPU: кодирование адресов ====================
P  = 2**256 - 2**32 - 977
ALPH = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

_B58_P2 = 58*58
_B58_P4 = _B58_P2 * _B58_P2
_B58_2 = [ALPH[i // 58] + ALPH[i % 58] for i in range(_B58_P2)]

def b58(b):
    """base58: по 4 цифры за divmod, пары цифр — из таблицы."""
    n = int.from_bytes(b, 'big')
    if n == 0:
        s = ''
    else:
        chunks = []
        while n:
            n, r_ = divmod(n, _B58_P4)
            chunks.append(r_)
        parts = [''] * len(chunks)
        v, ds = chunks[-1], []
        while v:
            v, r_ = divmod(v, 58); ds.append(ALPH[r_])
        parts[0] = ''.join(reversed(ds))
        for idx in range(1, len(chunks)):
            c_ = chunks[len(chunks) - 1 - idx]
            parts[idx] = _B58_2[c_ // _B58_P2] + _B58_2[c_ % _B58_P2]
        s = ''.join(parts)
    pad = 0
    for byte in b:
        if byte == 0: pad += 1
        else: break
    return '1'*pad + s

def b58check(b):
    return b58(b + hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4])

def hash160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()

def pub_compressed(x_, y_):
    return bytes([2 + (y_ & 1)]) + x_.to_bytes(32, 'big')

def pub_uncompressed(x_, y_):
    return b'\x04' + x_.to_bytes(32, 'big') + y_.to_bytes(32, 'big')

def p2pkh(pub):
    return b58check(b'\x00' + hash160(pub))

def p2sh(pub):
    script = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'
    return b58check(b'\x05' + hash160(script))

def p2pkh_from_h(h):
    """P2PKH из уже посчитанного hash160(публичного ключа)."""
    return b58check(b'\x00' + h)

def p2sh_from_h(h):
    """P2SH-P2PKH: hash160(скрипта) от hash160(ключа)."""
    script = b'\x76\xa9\x14' + h + b'\x88\xac'
    return b58check(b'\x05' + hash160(script))

def wif(priv, compressed=True):
    payload = b'\x80' + priv.to_bytes(32, 'big') + (b'\x01' if compressed else b'')
    return b58check(payload)

# --- bech32 (BIP-173) ---
BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

def bech32_polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= GEN[i]
    return chk

def bech32_from_h(h, hrp='bc'):
    data = [0]
    acc = bits = 0
    for byte in h:
        acc = (acc << 8) | byte; bits += 8
        while bits >= 5:
            bits -= 5; data.append((acc >> bits) & 31)
    if bits: data.append((acc << (5 - bits)) & 31)
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data
    pm = bech32_polymod(values + [0]*6) ^ 1
    return hrp + '1' + ''.join(BECH32_CHARSET[d] for d in data) + \
           ''.join(BECH32_CHARSET[(pm >> 5*(5-i)) & 31] for i in range(6))

def p2wpkh(pub, hrp='bc'):
    return bech32_from_h(hash160(pub), hrp)

# ==================== выбор типов ====================
TYPE_NAMES = {
    'pkh_c': 'P2PKH compressed',
    'pkh_u': 'P2PKH uncompressed',
    'psh_c': 'P2SH compressed',
    'psh_u': 'P2SH uncompressed',
    'b32':   'P2WPKH bech32',
}
DEFAULT_TYPES = ['pkh_c', 'pkh_u', 'psh_c', 'psh_u']

def parse_types(s):
    if s is None:
        return list(DEFAULT_TYPES)
    types = [t.strip() for t in s.split(',') if t.strip()]
    bad = [t for t in types if t not in TYPE_NAMES]
    if bad:
        raise SystemExit(f'неизвестные типы: {", ".join(bad)}\n'
                         f'доступны: {", ".join(TYPE_NAMES)}')
    seen, uniq = set(), []
    for t in types:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq or list(DEFAULT_TYPES)

def parse_wif(s):
    if s is None:
        return 'c'
    s = s.strip().lower()
    if s not in ('c', 'u', 'both', 'none'):
        raise SystemExit('неизвестный режим WIF: ' + s +
                         '\nдоступны: c, u, both, none')
    return s

def parse_bits(s):
    """--bits N | A-B -> (blo, bhi): равномерный интервал [2**blo, 2**bhi).

    N   -> [2^(N-1), 2^N)         (ключ ровно с N битами)
    A-B -> [2^(A-1), 2^B)         (биты от A до B включительно)
    """
    if s is None:
        return 0, 256
    s = s.strip().lower().replace(' ', '')
    if '-' in s:
        a, b = s.split('-', 1)
        if not (a.isdigit() and b.isdigit()):
            raise SystemExit('неверный формат --bits: ' + s +
                             '\nожидается N или A-B, биты 1..256')
        a, b = int(a), int(b)
    else:
        if not s.isdigit():
            raise SystemExit('неверный формат --bits: ' + s +
                             '\nожидается N или A-B, биты 1..256')
        a = b = int(s)
    if not (1 <= a <= b <= 256):
        raise SystemExit(f'--bits {s}: нужно 1 <= A <= B <= 256')
    return a - 1, b

# ==================== GPU ====================
M64 = (1 << 64) - 1
N_LIMBS = np.array([0xBFD25E8CD0364141, 0xBAAEDCE6AF48A03B,
                    0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF], dtype=np.uint64)

def build_table_limbs():
    """Таблица wNAF(w=3): 2^i*(2j+1)*G, j=0..1, i=0..256 — LE-лимбы."""
    gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    def dbl(x_, y_):
        lam = (3*x_*x_) * pow(2*y_, P-2, P) % P
        xr = (lam*lam - 2*x_) % P
        yr = (lam*(x_ - xr) - y_) % P
        return xr, yr
    def padd(p1, p2):
        lam = (p2[1]-p1[1]) * pow(p2[0]-p1[0], P-2, P) % P
        xr = (lam*lam - p1[0] - p2[0]) % P
        yr = (lam*(p1[0] - xr) - p1[1]) % P
        return xr, yr
    g2 = dbl(gx, gy)
    pts = [(gx, gy), padd(g2, (gx, gy))]      # G и 3G = 2G+G
    tbl = np.zeros(257*16, np.uint64)
    for i in range(257):
        for j, (px, py) in enumerate(pts):
            for q in range(4):
                tbl[(i*2 + j)*8 + q]     = (px >> (64*q)) & M64
                tbl[(i*2 + j)*8 + 4 + q] = (py >> (64*q)) & M64
        pts = [dbl(px, py) for px, py in pts]  # 2^(i+1)*G и 3*2^(i+1)*G
    return tbl

class GpuMultiplier:
    def __init__(self):
        import pycuda.driver as cuda
        from pycuda.compiler import SourceModule
        import pycuda.autoinit                    # создаёт контекст
        self.mod = SourceModule(KERNEL_SRC)
        self.kern = self.mod.get_function('ec_kernel')
        self.ctx = cuda.Context.get_current()     # контекст для push/pop в потоке
        tbl = build_table_limbs()
        gta, size = self.mod.get_global('GT')
        cuda.memcpy_htod(gta, tbl.tobytes())      # таблица в constant-память
    def multiply(self, keys):
        """keys: (n,4) uint64 LE. Возврат: (n,8) uint64 — x,y в LE-лимбах."""
        import pycuda.driver as cuda
        n = keys.shape[0]
        out = np.zeros((n, 8), np.uint64)
        blocks = (n + 255) // 256
        self.kern(cuda.In(keys), cuda.Out(out), np.int32(n),
                  block=(256, 1, 1), grid=(blocks, 1))
        return out

def ge_n(limbs):
    """Маска ключей >= N (LE-лимбы, сравнение со старших)."""
    m = np.ones(len(limbs), bool)
    ge = np.zeros(len(limbs), bool)
    for i in (3, 2, 1, 0):
        ge |= m & (limbs[:, i] > N_LIMBS[i])
        m &= (limbs[:, i] == N_LIMBS[i])
    return ge

def gen_batch(n, blo=0, bhi=256):
    """n ключей из os.urandom, равномерно в [2**blo, 2**bhi).

    По умолчанию blo=0, bhi=256 — весь диапазон [1, N-1], прежнее поведение.
    Способ: равномерный черновик r из [0, 2^bhi) (обрезка старших бит),
    отбраковка r < 2^blo, k >= N и k == 0 — остаток равномерен в интервале.
    """
    out = np.zeros((n, 4), np.uint64)
    got = 0
    if bhi < 256:
        qh, rh = divmod(bhi, 64)
        hi_mask = np.uint64((1 << rh) - 1) if rh else np.uint64(0)
    if blo > 0:
        ql, rl = divmod(blo, 64)
        keep = np.uint64(((1 << 64) - 1) ^ ((1 << rl) - 1)) if rl else np.uint64(0)
    while got < n:
        m = n - got
        limbs = np.frombuffer(os.urandom(32*m), dtype='<u8').reshape(m, 4).copy()
        if bhi < 256:                       # обрезаем биты >= bhi: r в [0, 2^bhi)
            if rh:
                limbs[:, qh] &= hi_mask
            limbs[:, qh+1:] = 0
        ok = ~(ge_n(limbs) |
               (limbs[:, 0] == 0) & (limbs[:, 1] == 0) &
               (limbs[:, 2] == 0) & (limbs[:, 3] == 0))
        if blo > 0:                         # отбраковка r < 2^blo
            hi_nonzero = np.zeros(m, bool)
            for i_ in range(ql + 1, 4):
                hi_nonzero |= limbs[:, i_] != 0
            if rl:
                ge_lo = hi_nonzero | ((limbs[:, ql] & keep) != 0)
            else:
                ge_lo = hi_nonzero | (limbs[:, ql] != 0)
            ok &= ge_lo
        good = limbs[ok]
        out[got:got+len(good)] = good
        got += len(good)
    return out

def xy_from_out(row):
    """Строка (8, uint64 LE) -> x, y как целые."""
    x = int.from_bytes(row[:4].tobytes(), 'little')
    y = int.from_bytes(row[4:].tobytes(), 'little')
    return x, y

# ==================== кодирование пакета (используется и пулом) ====================
_ENC_CTX = {}

def _encode_init(types, wf, write_priv):
    _ENC_CTX['types'] = types
    _ENC_CTX['wf'] = wf
    _ENC_CTX['write_priv'] = write_priv

def _encode(keys_bytes, res_bytes):
    """Кодирует пакет: (bytes ключей, bytes результатов) -> список строк.

    hash160 сжатого ключа считается один раз и переиспользуется для
    pkh_c/psh_c/b32; uncompressed-ключ строится только если он нужен.
    Строки идут в порядке колонок заголовка.
    """
    keys = np.frombuffer(keys_bytes, dtype='<u8').reshape(-1, 4)
    res = np.frombuffer(res_bytes, dtype='<u8').reshape(-1, 8)
    types = _ENC_CTX['types']
    wf = _ENC_CTX['wf']
    wp = _ENC_CTX['write_priv']
    need_c = wf in ('c', 'both')
    need_u = wf in ('u', 'both')
    lines = []
    ap = lines.append
    for j in range(len(keys)):
        rj = res[j]
        xbe = rj[:4].tobytes()[::-1]              # x, big-endian
        ybe = rj[4:].tobytes()[::-1]              # y, big-endian
        pc = bytes((2 + (ybe[31] & 1),)) + xbe    # сжатый ключ без big int
        h = hash160(pc)
        row = []
        if wp or need_c or need_u:
            k = int.from_bytes(keys[j].tobytes(), 'little')
            if wp:     row.append(format(k, '064x'))
            if need_c: row.append(wif(k, True))
            if need_u: row.append(wif(k, False))
        pu = hu = None
        for t in types:
            if   t == 'pkh_c': row.append(p2pkh_from_h(h))
            elif t == 'psh_c': row.append(p2sh_from_h(h))
            elif t == 'b32':   row.append(bech32_from_h(h))
            else:
                if pu is None:
                    pu = b'\x04' + xbe + ybe
                    hu = hash160(pu)
                row.append(p2pkh_from_h(hu) if t == 'pkh_u' else p2sh_from_h(hu))
        ap(' '.join(row) + '\n')
    return lines

# ==================== main ====================
if __name__ == '__main__':
    total, types_s, wif_s, out, batch = 100_000, None, None, 'addresses.txt', 262_144
    write_priv = True
    split_mb = 0
    bits_s = None
    jobs = max(1, min(16, (os.cpu_count() or 2) - 1))
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ('-t', '--types'):     types_s = argv[i+1]; i += 2
        elif a in ('-w', '--wif'):     wif_s = argv[i+1];   i += 2
        elif a in ('-b', '--batch'):   batch = int(argv[i+1]); i += 2
        elif a in ('-o', '--output'):  out = argv[i+1]; i += 2
        elif a in ('-n', '--no-priv'): write_priv = False; i += 1
        elif a in ('-j', '--jobs'):    jobs = max(1, int(argv[i+1])); i += 2
        elif a in ('-s', '--split'):   split_mb = int(argv[i+1]); i += 2
        elif a in ('-bits', '--bits'): bits_s = argv[i+1];   i += 2
        else:                          total = int(a); i += 1
    types = parse_types(types_s)
    wf = parse_wif(wif_s)
    blo, bhi = parse_bits(bits_s)
    bits_desc = ('полный диапазон [1, N-1]' if bits_s is None
                 else f'биты {bits_s} -> [2^{blo}, 2^{bhi})')

    gpu = GpuMultiplier()

    # --- самопроверка: канонические векторы через реальный GPU-путь ---
    _keys = np.array([[1, 0, 0, 0], [2, 0, 0, 0]], np.uint64)
    _out = gpu.multiply(_keys)
    _x1, _y1 = xy_from_out(_out[0])
    _x2, _y2 = xy_from_out(_out[1])
    assert p2pkh(pub_compressed(_x1, _y1)) == '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'
    assert p2pkh(pub_compressed(_x2, _y2)) == '1cMh228HTCiwS8ZsaakH8A8wze1JR5ZsP'
    assert wif(1, True)  == 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn'
    assert wif(1, False) == '5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf'
    assert p2wpkh(pub_compressed(_x1, _y1)) == 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
    print('самопроверка пройдена: GPU-ядро и кодировка сходятся с векторами')

    if not write_priv and wf == 'none':
        print('ПРЕДУПРЕЖДЕНИЕ: priv_hex отключён и WIF выключен — '
              'приватные ключи будут утеряны безвозвратно.')

    header = []
    if write_priv:          header.append('priv_hex')
    if wf in ('c', 'both'): header.append('wif_c')
    if wf in ('u', 'both'): header.append('wif_u')
    header += [TYPE_NAMES[t] for t in types]

    use_pool = jobs > 1 and total >= 100_000
    if use_pool:
        pool = cf.ProcessPoolExecutor(max_workers=jobs,
                                       initializer=_encode_init,
                                       initargs=(types, wf, write_priv))
    else:
        pool = None
    _encode_init(types, wf, write_priv)   # контекст и для родителя

    q = queue.Queue(maxsize=2)
    def _batches():
        n_ = 0
        while n_ < total:
            cnt_ = min(batch, total - n_)
            yield gen_batch(cnt_, blo, bhi), cnt_
            n_ += cnt_
    def _gpu_worker():
        # CUDA-контекст привязан к потоку, в котором создан;
        # переносим его в этот поток
        gpu.ctx.push()
        try:
            for keys_, cnt_ in _batches():
                q.put((gpu.multiply(keys_), keys_, cnt_))
        except Exception as e_:
            q.put(e_)
            return
        finally:
            gpu.ctx.pop()
        q.put(None)
    threading.Thread(target=_gpu_worker, daemon=True).start()

    # --- разбивка выходного файла на части по -s МБ ---
    base_, ext_ = os.path.splitext(out)
    max_bytes = split_mb * 1024 * 1024 if split_mb > 0 else None
    part = [0]           # номер текущей части (1-based)
    fobj = [None]
    fbytes = [0]         # байт записано в текущую часть

    def _open_next():
        if fobj[0] is not None:
            fobj[0].close()
        part[0] += 1
        name = f'{base_}{part[0]}{ext_}' if max_bytes else out
        fobj[0] = open(name, 'w')
        fobj[0].write(' '.join(header) + '\n')
        fbytes[0] = len(' '.join(header)) + 1

    def _write(lines):
        # ротация до записи: часть растёт не больше лимита плюс один пакет
        size = sum(map(len, lines))
        if max_bytes and fbytes[0] + size > max_bytes:
            _open_next()
        fobj[0].writelines(lines)
        fbytes[0] += size

    futs = deque()
    n = 0
    try:
        _open_next()
        t0 = time.time()
        while True:
            item = q.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
            res_, keys_, cnt_ = item
            n += cnt_
            if pool is not None:
                futs.append(pool.submit(_encode, keys_.tobytes(), res_.tobytes()))
                if len(futs) > jobs * 2:
                    _write(futs.popleft().result())
            else:
                _write(_encode(keys_.tobytes(), res_.tobytes()))
        while futs:
            _write(futs.popleft().result())
        dt = time.time() - t0
    finally:
        if fobj[0] is not None:
            fobj[0].close()
        if pool is not None:
            pool.shutdown(wait=True)
    print(f'готово: {n} адресов -> {out} за {dt:.1f}s ({n/dt:.0f} ключей/с, '
          f'GPU+конвейер, пакет: {batch}, процессов: {jobs if use_pool else 1}, '
          f'частей: {part[0] if max_bytes else 1}, '
          f'wif: {wf}, bits: {bits_desc}, типы: {", ".join(types)})')
