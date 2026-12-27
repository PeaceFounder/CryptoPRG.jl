using Test
using CryptoPRG.BlumBlumShub: PRG
using CryptoPRG.Verificatum: PRGIterator

# Crypto++ is the reference for this generator. The test vectors are the ones with which it validates its own implementation.
# https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/validat6.cpp#L257-L309
p =
    big"212004934506826557583707108431463840565872545889679278744389317666981496005411448865750399674653351"
q =
    big"100677295735404212434355574418077394581488455772477016953458064183204108039226017738610663984508231"
seed =
    big"63239752671357255800299643604761065219897634268887145610573595874544114193025997412441121667211431"

prg = PRG(p, q, seed)

@test bytes2hex(prg[1:20]) == "49ea2cfdb01064a0bbb92af101dac18a94f7b7ce"
@test bytes2hex(prg[11:20]) == "2af101dac18a94f7b7ce"
@test bytes2hex(prg[1234568:1234587]) == "744548aeacb70edfafd7d50e8e2983756b2746a1"

# Small numbers which we may check by hand. With p = 11, q = 23 and seed = 3 the states after x₀ = 9 are
# 81, 236, 36, 31, 202, 71, 234, 108, ...
# from which the three lowest bits are 001, 100, 100, 111, 010, 111, 010, 100, ...

@test PRG(11, 23, 3)[1:3] == [0b00110010, 0b01110101, 0b11010100]

function generate_block(p, q, seed, N)

    n = big(p) * q
    max_bits = ndigits(ndigits(n, base = 2), base = 2) - 1

    current = powermod(seed, 4, n)
    bits_left = max_bits

    block = zeros(UInt8, N)

    for i = 1:N, _ = 1:8
        if bits_left == 0
            current = powermod(current, 2, n)
            bits_left = max_bits
        end
        bits_left -= 1
        block[i] = (block[i] << 1) | isodd(current >> bits_left)
    end

    return block
end

@test generate_block(p, q, seed, 20) == prg[1:20]

# Mersenne primes are congruent to 3 mod 4. A product of 2^a - 1 and 2^b - 1 is a + b bits long, so here are sizes
# on both sides of a power of two, where the number of bits taken from every state changes, and ones used in practice.

for (a, b) in [(2, 3), (2, 5), (3, 5), (2, 61), (3, 61), (521, 607), (1279, 2203)]

    parameters = (big(2)^a - 1, big(2)^b - 1, 5)

    mersenne_prg = PRG(parameters...)
    block = generate_block(parameters..., 100)

    @test mersenne_prg[1:100] == block
    @test all(mersenne_prg[i:j] == block[i:j] for i = 1:30 for j = (i-1):40)
end

# The position of a far byte counted in bits overflows Int64, which must not bring back the bytes from the beginning
far = Int64(2)^61
@test prg[(far+1):(far+10)] == prg[(big(far)+1):(big(far)+10)]

# Random numbers are cast from the byte string in the same way as for other generators
@test rand(prg, BigInt, 10; n = 256) ==
      [parse(BigInt, bytes2hex(prg[(32i+1):(32i+32)]), base = 16) for i = 0:9]
@test rand(prg, BigInt; n = 256) == parse(BigInt, bytes2hex(prg[1:32]), base = 16)
@test rand(prg, 1:100, 10) == mod.(prg[1:10], 100) .+ 1
@test rand(prg, big(1):big(100)) == rand(prg, 1:100, 10)[1]
@test [x for (i, x) in zip(1:10, PRGIterator{BigInt}(prg, 256))] == rand(prg, BigInt, 10; n = 256)

# Parameters for which the output would NOT be pseudorandom
@test_throws ArgumentError PRG(p, p, seed) # not distinct
@test_throws ArgumentError PRG(13, 23, 3) # 13 is congruent to 1 mod 4
@test_throws ArgumentError PRG(15, 23, 2) # 15 is not a prime
@test_throws ArgumentError PRG(11, 23, 33) # not coprime to 11 * 23
@test_throws ArgumentError PRG(11, 23, 0)
@test_throws ArgumentError PRG(11, 23, 1) # all states would be 1

@test_throws BoundsError prg[0:10]
