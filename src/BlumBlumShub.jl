module BlumBlumShub

import ..CryptoPRG: AbstractPRG, bitlength
using Primes: isprime

"""
    PRG(p::Integer, q::Integer, seed::Integer)

Blum Blum Shub pseudorandom number generator. It repeatedly squares a secret number modulo `n = p * q` and outputs the
lowest bits of every result.

The byte string `prg[i:j]` is the same as the one produced by the `BlumBlumShub` class in
[Crypto++](https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/blumshub.cpp). The states are `x₀ = seed^2 mod n`
and `xᵢ₊₁ = xᵢ^2 mod n`. Starting with `x₁`, each of them contributes its `floor(log2(bitlength(n)))` lowest bits, the
most significant one first. The original paper uses only the lowest bit; using several of them is justified by
Vazirani and Vazirani.

As `p` and `q` are known, any state can be computed directly and `prg[i:j]` does not go through the bytes before `i`.
Random numbers are cast from the byte string in the same way as for `Verificatum.PRG`.

# Arguments
- `p::Integer`, `q::Integer`: Distinct primes congruent to 3 mod 4. They must be kept secret and be large enough for
  `n` to be infeasible to factor. Crypto++ asks for at least 512 bits each
- `seed::Integer`: Secret number coprime to `n`. It should be random and about as large as `n`

# Throws
- `ArgumentError`: If `p` and `q` are not distinct primes congruent to 3 modulo 4, or if `seed` is not coprime to `n` or
  squares to 1 modulo `n`, in which case all states would be equal

# References
- [L. Blum, M. Blum, M. Shub. A Simple Unpredictable Pseudo-Random Number Generator. SIAM Journal on Computing 15(2), 364-383 (1986)](https://doi.org/10.1137/0215025)
- [U. V. Vazirani, V. V. Vazirani. Efficient and Secure Pseudo-Random Number Generation. 25th Annual Symposium on Foundations of Computer Science, 458-463 (1984)](https://doi.org/10.1109/SFCS.1984.715948)
"""
struct PRG <: AbstractPRG
    n::BigInt
    φ::BigInt # (p - 1) * (q - 1)
    x₀::BigInt
    k::Int # bits taken from every state

    function PRG(p::Integer, q::Integer, seed::Integer)
        p != q && all(x -> mod(x, 4) == 3 && isprime(x), (p, q)) ||
            throw(ArgumentError("p and q must be distinct primes congruent to 3 mod 4"))

        n = big(p) * q
        x₀ = powermod(seed, 2, n)

        gcd(seed, n) == 1 && x₀ != 1 || throw(
            ArgumentError(
                "seed must be coprime to p * q and must not square to 1 mod p * q",
            ),
        )

        return new(n, (big(p) - 1) * (q - 1), x₀, bitlength(bitlength(n)) - 1)
    end
end

function Base.getindex(prg::PRG, range::AbstractUnitRange{<:Integer})
    first(range) < 1 && throw(BoundsError(prg, range))

    (; n, φ, x₀, k) = prg

    # The state in which the first byte begins and how many of its bits belong to the bytes before
    i, offset = divrem(8 * (big(first(range)) - 1), k)

    # x₀^(2^(i + 1)) mod n, where by Euler's theorem the exponent can be reduced modulo φ
    x = powermod(x₀, powermod(2, i + 1, φ), n)

    mask = (UInt64(1) << k) - 1
    buffer = (x % UInt64) & mask
    available = k - Int(offset)

    bytes = Vector{UInt8}(undef, length(range))

    for j in eachindex(bytes)
        while available < 8
            x = mod(x * x, n)
            buffer = (buffer << k) | ((x % UInt64) & mask)
            available += k
        end

        available -= 8
        bytes[j] = (buffer >> available) % UInt8
    end

    return bytes
end

end
