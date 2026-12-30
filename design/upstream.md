# Public methods in web-token/jwt-library 5.0.0

## Checker/AlgorithmChecker.php

```php
__construct( private array $supportedAlgorithms, private bool $protectedHeader = false )
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/AudienceChecker.php

```php
__construct( private string $audience, private bool $protectedHeader = false )
checkClaim(mixed $value) void
checkHeader(mixed $value) void
supportedClaim() string
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/CallableChecker.php

```php
__construct( private readonly string $key, private $callable, private readonly bool $protectedHeaderOnly = true )
checkClaim(mixed $value) void
supportedClaim() string
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/ClaimChecker.php

```php
checkClaim(mixed $value) void
supportedClaim() string
```

## Checker/ClaimCheckerManager.php

```php
__construct(iterable $checkers)
getCheckers() array
check(array $claims, array $mandatoryClaims = []) array
```

## Checker/ClaimCheckerManagerFactory.php

```php
create(array $aliases) ClaimCheckerManager
add(string $alias, ClaimChecker $checker) void
```

## Checker/ClaimCheckerManagerInterface.php

```php
getCheckers() array
check(array $claims, array $mandatoryClaims = []) array
```

## Checker/ExpirationTimeChecker.php

```php
__construct( private ClockInterface $clock, private int $allowedTimeDrift = 0, private bool $protectedHeaderOnly = false, )
checkClaim(mixed $value) void
supportedClaim() string
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/HeaderChecker.php

```php
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/HeaderCheckerManager.php

```php
__construct(iterable $checkers, iterable $tokenTypes)
getCheckers() array
check(JWT $jwt, int $index, array $mandatoryHeaderParameters = []) void
```

## Checker/HeaderCheckerManagerFactory.php

```php
create(array $aliases) HeaderCheckerManager
add(string $alias, HeaderChecker $checker) void
addTokenTypeSupport(TokenTypeSupport $tokenType) void
```

## Checker/HeaderCheckerManagerInterface.php

```php
getCheckers() array
check(JWT $jwt, int $index, array $mandatoryHeaderParameters = []) void
```

## Checker/InvalidClaimException.php

```php
__construct( string $message, private readonly string $claim, private readonly mixed $value )
getClaim() string
getValue() mixed
```

## Checker/InvalidHeaderException.php

```php
__construct( string $message, private readonly string $header, private readonly mixed $value )
getHeader() string
getValue() mixed
```

## Checker/IsEqualChecker.php

```php
__construct( private string $key, private mixed $value, private bool $protectedHeaderOnly = true )
checkClaim(mixed $value) void
supportedClaim() string
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/IssuedAtChecker.php

```php
__construct( private ClockInterface $clock, private int $allowedTimeDrift = 0, private bool $protectedHeaderOnly = false, )
checkClaim(mixed $value) void
supportedClaim() string
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/IssuerChecker.php

```php
__construct( private array $issuers, private bool $protectedHeader = false )
checkClaim(mixed $value) void
checkHeader(mixed $value) void
supportedClaim() string
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/MissingMandatoryClaimException.php

```php
__construct( string $message, private readonly array $claims )
getClaims() array
```

## Checker/MissingMandatoryHeaderParameterException.php

```php
__construct( string $message, private readonly array $parameters )
getParameters() array
```

## Checker/NotBeforeChecker.php

```php
__construct( private ClockInterface $clock, private int $allowedTimeDrift = 0, private bool $protectedHeaderOnly = false, )
checkClaim(mixed $value) void
supportedClaim() string
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/TokenHeaders.php

```php
__construct( private array $protectedHeader = [], private array $unprotectedHeader = [] )
getProtectedHeader() array
getUnprotectedHeader() array
```

## Checker/TokenTypeSupport.php

```php
retrieveTokenHeaders(JWT $jwt, int $index) TokenHeaders
supports(JWT $jwt) bool
```

## Checker/TypeChecker.php

```php
__construct(string|array $acceptedTypes)
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Checker/UnencodedPayloadChecker.php

```php
checkHeader(mixed $value) void
supportedHeader() string
protectedHeaderOnly() bool
```

## Console/GeneratorCommand.php

```php
setJwkFactory(JWKFactoryInterface $jwkFactory) void
isEnabled() bool
```

## Console/JKULoaderCommand.php

```php
__construct( private readonly JKUFactory $jkuFactory, ?string $name = null )
```

## Console/KeyAnalyzerCommand.php

```php
__construct( private readonly KeyAnalyzerManager $analyzerManager, ?string $name = null )
```

## Console/KeysetAnalyzerCommand.php

```php
__construct( private readonly KeysetAnalyzerManager $keysetAnalyzerManager, private readonly KeyAnalyzerManager $keyAnalyzerManager, ?string $name = null )
```

## Console/X5ULoaderCommand.php

```php
__construct( private readonly X5UFactory $x5uFactory, ?string $name = null )
```

## Core/Algorithm.php

```php
name() string
allowedKeyTypes() array
```

## Core/AlgorithmManager.php

```php
__construct(iterable $algorithms)
has(string $algorithm) bool
all() array
list() array
get(string $algorithm) Algorithm
with(Algorithm ...$algorithms) self
```

## Core/AlgorithmManagerFactory.php

```php
__construct(iterable $algorithms = [])
add(string $alias, Algorithm $algorithm) void
create(array $aliases) AlgorithmManager
```

## Core/JWK.php

```php
__construct(array $values)
createFromJson(#[SensitiveParameter] string $json, bool $unbounded = false) self
jsonSerialize() array
get(string $key)
getString(string $key) string
find(string $key) mixed
kty() string
alg() ?string
use() ?string
has(string $key) bool
all() array
thumbprint(string $hash_algorithm) string
thumbprintUri(string $hashAlgorithm = JwkThumbprintUri::DEFAULT_HASH_ALGORITHM) string
toPublic() self
```

## Core/JWKSet.php

```php
__construct(array $keys)
createFromKeyData(array $data) self
createFromJson(#[SensitiveParameter] string $json, bool $unbounded = false) self
all() array
with(JWK $jwk) self
without(int|string $key) self
has(int|string $index) bool
get(int|string $index) JWK
jsonSerialize() array
count($mode = COUNT_NORMAL) int
selectKey(string $type, ?Algorithm $algorithm = null, array $restrictions = []) ?JWK
selectKeyByThumbprintUri(string|JwkThumbprintUri $uri) ?JWK
getIterator() Traversable
```

## Core/JWT.php

```php
getPayload() ?string
```

## Core/JwkThumbprintUri.php

```php
fromKey(JWK $jwk, string $hashAlgorithm = self::DEFAULT_HASH_ALGORITHM) self
parse(string $uri) self
isValid(string $uri) bool
hashAlgorithms() array
hashAlgorithm() string
thumbprint() string
matches(JWK $jwk) bool
toString() string
__toString() string
```

## Core/Util/AKPKey.php

```php
supportsOpenSSL() bool
isProvidedByOpenSSL() bool
missingDependency() string
checkKey(JWK $key, string $algorithm) void
generate(string $algorithm, ?string $seed = null) JWK
publicKeyFromSeed(string $algorithm, string $seed) string
sign(JWK $key, string $input) string
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
convertToPKCS8PEM(JWK $key) string
convertPrivateKeyToPKCS8PEM(JWK $key) string
convertPublicKeyToPEM(JWK $key) string
isMLDSAPEM(string $pem) bool
loadFromPEM(string $pem) array
```

## Core/Util/AliasedRegistry.php

```php
aliases() array
all() array
```

## Core/Util/Base64UrlSafe.php

```php
encode(#[SensitiveParameter] string $binString) string
encodeUnpadded(#[SensitiveParameter] string $src) string
decode(#[SensitiveParameter] string $encodedString, bool $strictPadding = false) string
decodeNoPadding(#[SensitiveParameter] string $encodedString) string
```

## Core/Util/BigInteger.php

```php
createFromBinaryString(string $value) self
createFromDecimal(int $value) self
createFromBigInteger(BrickBigInteger $value) self
toBytes() string
add(self $y) self
subtract(self $y) self
multiply(self $x) self
divide(self $x) self
modPow(self $e, self $n) self
mod(self $d) self
modInverse(self $m) self
compare(self $y) int
equals(self $y) bool
random(self $y) self
gcd(self $y) self
lowerThan(self $y) bool
isEven() bool
get() BrickBigInteger
```

## Core/Util/BoundedJsonDecoder.php

```php
decode(#[SensitiveParameter] string $json) mixed
decodeSerialization(#[SensitiveParameter] string $json) mixed
hasExceededMaxDepth() bool
hasExceededMaxValues() bool
checkDocument(#[SensitiveParameter] string $json, bool $unbounded) void
exceedsMaxValues(#[SensitiveParameter] string $json) bool
```

## Core/Util/ECKey.php

```php
convertToPEM(JWK $jwk) string
convertToPKCS8PEM(JWK $jwk) string
convertPrivateKeyToPKCS8PEM(JWK $jwk) string
convertPublicKeyToPEM(JWK $jwk) string
convertPrivateKeyToPEM(JWK $jwk) string
createECKey(string $curve, array $values = []) JWK
```

## Core/Util/ECSignature.php

```php
toAsn1(string $signature, int $length) string
fromAsn1(string $signature, int $length) string
```

## Core/Util/Ecc/BrainpoolCurve.php

```php
curve256() Curve
curve384() Curve
curve512() Curve
```

## Core/Util/Ecc/Curve.php

```php
__construct( private int $size, private BigInteger $prime, private BigInteger $a, private BigInteger $b, private Point $generator )
__toString() string
getA() BigInteger
getB() BigInteger
getPrime() BigInteger
getSize() int
getPoint(BigInteger $x, BigInteger $y, ?BigInteger $order = null) Point
getPublicKeyFrom(BigInteger $x, BigInteger $y) PublicKey
contains(BigInteger $x, BigInteger $y) bool
add(Point $one, Point $two) Point
mul(Point $one, BigInteger $n) Point
cmp(self $other) int
equals(self $other) bool
getDouble(Point $point) Point
createPrivateKey() PrivateKey
createPublicKey(PrivateKey $privateKey) PublicKey
getGenerator() Point
```

## Core/Util/Ecc/EcDH.php

```php
computeSharedKey(Curve $curve, PublicKey $publicKey, PrivateKey $privateKey) BigInteger
```

## Core/Util/Ecc/KoblitzCurve.php

```php
secp256k1() Curve
```

## Core/Util/Ecc/Math.php

```php
equals(BigInteger $first, BigInteger $other) bool
add(BigInteger $augend, BigInteger $addend) BigInteger
toString(BigInteger $value) string
inverseMod(BigInteger $a, BigInteger $m) BigInteger
baseConvert(string $number, int $from, int $to) string
```

## Core/Util/Ecc/ModularArithmetic.php

```php
sub(BigInteger $minuend, BigInteger $subtrahend, BigInteger $modulus) BigInteger
mul(BigInteger $multiplier, BigInteger $muliplicand, BigInteger $modulus) BigInteger
div(BigInteger $dividend, BigInteger $divisor, BigInteger $modulus) BigInteger
```

## Core/Util/Ecc/NistCurve.php

```php
curve256() Curve
curve384() Curve
curve521() Curve
```

## Core/Util/Ecc/Point.php

```php
create(BigInteger $x, BigInteger $y, ?BigInteger $order = null) self
infinity() self
isInfinity() bool
getOrder() BigInteger
getX() BigInteger
getY() BigInteger
cswap(self $a, self $b, int $cond) array
```

## Core/Util/Ecc/PrivateKey.php

```php
create(BigInteger $secret) self
getSecret() BigInteger
```

## Core/Util/Ecc/PublicKey.php

```php
__construct( private Point $point )
getPoint() Point
```

## Core/Util/Hash.php

```php
get(string $function) self
sha1() self
sha256() self
sha384() self
sha512() self
getLength() int
hash(string $text) string
name() string
t() string
```

## Core/Util/HeaderParameterChecker.php

```php
checkDuplicates(array $header1, array $header2) void
```

## Core/Util/JsonConverter.php

```php
encode(mixed $payload) string
decode(#[SensitiveParameter] string $payload, bool $unbounded = false) mixed
```

## Core/Util/KeyChecker.php

```php
checkKeyUsage(JWK $key, string $usage) void
checkKeyAgreementKeyUsage(JWK $key, string $usage) void
checkDirectEncryptionKeyUsage(JWK $key, string $usage) void
checkKeyAlgorithm(JWK $key, string $algorithm) void
```

## Core/Util/NamedInformationHash.php

```php
names() array
isSupported(string $name) bool
phpName(string $name) string
hash(string $name, string $data) string
```

## Core/Util/OKPKey.php

```php
supportsOpenSSL() bool
supportsSodium(string $curve) bool
isSmallOrderEd25519Point(string $x) bool
isSmallOrderEd448Point(string $x) bool
isEd25519Point(string $x) bool
isValidEd25519PublicKey(string $x) bool
isCurveSupported(string $curve) bool
generate(string $curve) JWK
generateWithOpenSSL(string $curve) JWK
signWithOpenSSL(JWK $privateKey, string $input) string
verifyWithOpenSSL(JWK $publicKey, #[SensitiveParameter] string $input, string $signature) bool
deriveSharedSecret(JWK $privateKey, JWK $publicKey) string
deriveSharedSecretWithOpenSSL(JWK $privateKey, JWK $publicKey) string
convertToPKCS8PEM(JWK $jwk) string
convertPrivateKeyToPKCS8PEM(JWK $jwk) string
convertPublicKeyToPEM(JWK $jwk) string
```

## Core/Util/RSAKey.php

```php
createFromJWK(JWK $jwk) self
getModulus() BigInteger
getModulusLength() int
getExponent() BigInteger
getPublicExponent() BigInteger
getPrivateExponent() ?BigInteger
getPrimes() array
getExponents() array
getCoefficient() ?BigInteger
isPublic() bool
toPublic(self $private) self
toArray() array
toPEM() string
applyPublicKey(self $key, string $input) string
applyPrivateKey(self $key, string $input) string
exponentiate(self $key, BigInteger $c) BigInteger
```

## Core/Util/SerializationFields.php

```php
string(array $data, string $key) ?string
requiredString(array $data, string $key) string
array(array $data, string $key) array
```

## Encryption/Algorithm/ContentEncryption/A128CBCHS256.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/A128GCM.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/A192CBCHS384.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/A192GCM.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/A256CBCHS512.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/A256GCM.php

```php
getCEKSize() int
name() string
```

## Encryption/Algorithm/ContentEncryption/AESCBCHS.php

```php
__construct()
allowedKeyTypes() array
encryptContent( string $data, string $cek, string $iv, ?string $aad, string $encoded_protected_header ) EncryptedContent
decryptContent( string $data, #[SensitiveParameter] string $cek, string $iv, ?string $aad, string $encoded_protected_header, string $tag ) string
getIVSize() int
```

## Encryption/Algorithm/ContentEncryption/AESGCM.php

```php
__construct()
allowedKeyTypes() array
encryptContent( string $data, string $cek, string $iv, ?string $aad, string $encoded_protected_header ) EncryptedContent
decryptContent( string $data, #[SensitiveParameter] string $cek, string $iv, ?string $aad, string $encoded_protected_header, string $tag ) string
getIVSize() int
```

## Encryption/Algorithm/ContentEncryptionAlgorithm.php

```php
encryptContent( string $data, string $cek, string $iv, ?string $aad, string $encoded_protected_header ) EncryptedContent
decryptContent( string $data, string $cek, string $iv, ?string $aad, string $encoded_protected_header, string $tag ) string
getIVSize() int
getCEKSize() int
```

## Encryption/Algorithm/EncryptedContent.php

```php
__construct( private string $ciphertext, private ?string $tag = null )
getCiphertext() string
getTag() ?string
```

## Encryption/Algorithm/KeyEncryption/A128GCMKW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/A128KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/A192GCMKW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/A192KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/A256GCMKW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/A256KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/AESGCMKW.php

```php
__construct()
allowedKeyTypes() array
wrapKey(JWK $key, string $cek, array $completeHeader) WrappedKey
unwrapKey( JWK $key, string $encrypted_cek, array $completeHeader, int $encryptionKeyLength ) string
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/AESKW.php

```php
__construct()
allowedKeyTypes() array
wrapKey(JWK $key, string $cek, array $completeHeader) WrappedKey
unwrapKey( JWK $key, string $encrypted_cek, array $completeHeader, int $encryptionKeyLength ) string
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/AbstractECDH.php

```php
allowedKeyTypes() array
getAgreementKey( int $encryptionKeyLength, string $algorithm, JWK $recipientKey, ?JWK $senderKey, array $complete_header = [] ) WrappedKey
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/AbstractECDHAESKW.php

```php
__construct()
allowedKeyTypes() array
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/Dir.php

```php
getCEK(JWK $key) string
name() string
allowedKeyTypes() array
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/DirectEncryption.php

```php
getCEK(JWK $key) string
```

## Encryption/Algorithm/KeyEncryption/ECDHES.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHESA128KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHESA192KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHESA256KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHESAESKW.php

```php
wrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $cek, int $encryption_key_length, array $complete_header ) WrappedKey
unwrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $encrypted_cek, int $encryption_key_length, array $complete_header ) string
```

## Encryption/Algorithm/KeyEncryption/ECDHSS.php

```php
name() string
getAgreementKey( int $encryptionKeyLength, string $algorithm, JWK $recipientKey, ?JWK $senderKey, array $complete_header = [] ) WrappedKey
```

## Encryption/Algorithm/KeyEncryption/ECDHSSA128KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHSSA192KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHSSA256KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/ECDHSSAESKW.php

```php
wrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $cek, int $encryption_key_length, array $complete_header ) WrappedKey
unwrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $encrypted_cek, int $encryption_key_length, array $complete_header ) string
```

## Encryption/Algorithm/KeyEncryption/KeyAgreement.php

```php
getAgreementKey( int $encryptionKeyLength, string $algorithm, JWK $recipientKey, ?JWK $senderKey, array $completeHeader = [] ) WrappedKey
```

## Encryption/Algorithm/KeyEncryption/KeyAgreementWithKeyWrapping.php

```php
wrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $cek, int $encryption_key_length, array $complete_header ) WrappedKey
unwrapAgreementKey( JWK $recipientKey, ?JWK $senderKey, string $encrypted_cek, int $encryption_key_length, array $complete_header ) string
```

## Encryption/Algorithm/KeyEncryption/KeyEncryption.php

```php
encryptKey(JWK $key, string $cek, array $completeHeader) WrappedKey
decryptKey(JWK $key, string $encrypted_cek, array $header, int $encryptionKeyLength) string
```

## Encryption/Algorithm/KeyEncryption/KeyWrapping.php

```php
wrapKey(JWK $key, string $cek, array $completeHeader) WrappedKey
unwrapKey( JWK $key, string $encrypted_cek, array $completeHeader, int $encryptionKeyLength ) string
```

## Encryption/Algorithm/KeyEncryption/PBES2AESKW.php

```php
__construct( private int $salt_size = 64, private int $nb_count = 4096, private int $max_count = self::DEFAULT_MAX_COUNT )
allowedKeyTypes() array
getMaxCount() int
wrapKey(JWK $key, string $cek, array $completeHeader) WrappedKey
unwrapKey( JWK $key, string $encrypted_cek, array $completeHeader, int $encryptionKeyLength ) string
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/PBES2HS256A128KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/PBES2HS384A192KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/PBES2HS512A256KW.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/RSA.php

```php
allowedKeyTypes() array
encryptKey(JWK $key, string $cek, array $completeHeader) WrappedKey
decryptKey(JWK $key, string $encrypted_cek, array $header, int $encryptionKeyLength) string
getKeyManagementMode() string
```

## Encryption/Algorithm/KeyEncryption/RSAOAEP.php

```php
name() string
```

## Encryption/Algorithm/KeyEncryption/RSAOAEP256.php

```php
getEncryptionMode() int
getHashAlgorithm() string
name() string
```

## Encryption/Algorithm/KeyEncryption/Util/AESKeyWrap.php

```php
unwrap(Wrapper $wrapper, #[SensitiveParameter] string $kek, string $encryptedKey) string
```

## Encryption/Algorithm/KeyEncryption/Util/ConcatKDF.php

```php
generate( #[SensitiveParameter] string $Z, string $algorithm, int $encryption_key_size, string $apu = '', string $apv = '' ) string
```

## Encryption/Algorithm/KeyEncryption/Util/RSACrypt.php

```php
encrypt(RSAKey $key, string $data, int $mode, ?string $hash = null) string
decrypt( RSAKey $key, string $plaintext, int $mode, ?string $hash, int $expectedKeyLength ) string
encryptWithRSA15(RSAKey $key, string $data) string
decryptWithRSA15(RSAKey $key, string $c, int $expectedKeyLength) string
encryptWithRSAOAEP(RSAKey $key, string $plaintext, string $hash_algorithm) string
decryptWithRSAOAEP(RSAKey $key, string $ciphertext, string $hash_algorithm) string
```

## Encryption/Algorithm/KeyEncryption/WrappedKey.php

```php
__construct( private string $key, private array $additionalHeader = [] )
getKey() string
getAdditionalHeader() array
```

## Encryption/Algorithm/KeyEncryptionAlgorithm.php

```php
getKeyManagementMode() string
```

## Encryption/DecryptionResult.php

```php
success(JWE $jwe, int $recipientIndex, ?JWK $key) self
failure(JWE $jwe, int $recipientIndex) self
isDecrypted() bool
getJwe() JWE
getRecipientIndex() int
getKey() ?JWK
```

## Encryption/JWE.php

```php
__construct( private ?string $ciphertext, private string $iv, private string $tag, private ?string $aad = null, private array $sharedHeader = [], private array $sharedProtectedHeader = [], private ?string $encodedSharedProtectedHeader = null, private array $recipients = [], private ?string $payload = null )
getPayload() ?string
countRecipients() int
isEncrypted() bool
getRecipients() array
getRecipient(int $id) Recipient
getCiphertext() ?string
getAAD() ?string
getIV() string
getTag() string
getEncodedSharedProtectedHeader() string
getSharedProtectedHeader() array
getSharedProtectedHeaderParameter(string $key)
hasSharedProtectedHeaderParameter(string $key) bool
getSharedHeader() array
getSharedHeaderParameter(string $key)
hasSharedHeaderParameter(string $key) bool
split() array
```

## Encryption/JWEBuilder.php

```php
__construct( AlgorithmManager $keyEncryptionAlgorithmManager, AlgorithmManager $contentEncryptionAlgorithmManager )
getKeyEncryptionAlgorithmManager() AlgorithmManager
getContentEncryptionAlgorithmManager() AlgorithmManager
withPayload(string $payload) self
withAAD(?string $aad) self
withSharedProtectedHeader(array $sharedProtectedHeader) self
withSharedHeader(array $sharedHeader) self
addRecipient(JWK $recipientKey, array $recipientHeader = []) self
withSenderKey(JWK $senderKey) self
build() JWE
```

## Encryption/JWEBuilderFactory.php

```php
__construct( private readonly AlgorithmManagerFactory $algorithmManagerFactory, )
create(array $encryptionAlgorithms) JWEBuilder
```

## Encryption/JWEBuilderInterface.php

```php
getKeyEncryptionAlgorithmManager() AlgorithmManager
getContentEncryptionAlgorithmManager() AlgorithmManager
withPayload(string $payload) self
withAAD(?string $aad) self
withSharedProtectedHeader(array $sharedProtectedHeader) self
withSharedHeader(array $sharedHeader) self
addRecipient(JWK $recipientKey, array $recipientHeader = []) self
withSenderKey(JWK $senderKey) self
build() JWE
```

## Encryption/JWEDecrypter.php

```php
__construct( AlgorithmManager $keyEncryptionAlgorithmManager, AlgorithmManager $contentEncryptionAlgorithmManager )
getKeyEncryptionAlgorithmManager() AlgorithmManager
getContentEncryptionAlgorithmManager() AlgorithmManager
decrypt( JWE $jwe, JWK|JWKSet $keys, int $recipientIndex, ?JWK $senderKey = null, ?callable $onError = null ) DecryptionResult
```

## Encryption/JWEDecrypterFactory.php

```php
__construct( private readonly AlgorithmManagerFactory $algorithmManagerFactory, )
create(array $encryptionAlgorithms) JWEDecrypter
```

## Encryption/JWEDecrypterInterface.php

```php
getKeyEncryptionAlgorithmManager() AlgorithmManager
getContentEncryptionAlgorithmManager() AlgorithmManager
decrypt( JWE $jwe, JWK|JWKSet $keys, int $recipientIndex, ?JWK $senderKey = null, ?callable $onError = null ) DecryptionResult
```

## Encryption/JWELoader.php

```php
__construct( private JWESerializerManager $serializerManager, private JWEDecrypterInterface $jweDecrypter, private ?HeaderCheckerManagerInterface $headerCheckerManager, private int $maxRecipients = self::DEFAULT_MAX_RECIPIENTS )
getJweDecrypter() JWEDecrypterInterface
getHeaderCheckerManager() ?HeaderCheckerManagerInterface
getSerializerManager() JWESerializerManager
loadAndDecrypt(string $token, JWK|JWKSet $keys) LoadingResult
```

## Encryption/JWELoaderFactory.php

```php
__construct( private JWESerializerManagerFactory $jweSerializerManagerFactory, private JWEDecrypterFactory $jweDecrypterFactory, private HeaderCheckerManagerFactory $headerCheckerManagerFactory )
create( array $serializers, array $encryptionAlgorithms, array $headerCheckers = [], int $maxRecipients = JWELoader::DEFAULT_MAX_RECIPIENTS ) JWELoader
```

## Encryption/JWELoaderInterface.php

```php
getJweDecrypter() JWEDecrypterInterface
getHeaderCheckerManager() ?HeaderCheckerManagerInterface
getSerializerManager() JWESerializerManager
loadAndDecrypt(string $token, JWK|JWKSet $keys) LoadingResult
```

## Encryption/JWETokenSupport.php

```php
supports(JWT $jwt) bool
retrieveTokenHeaders(JWT $jwt, int $index) TokenHeaders
```

## Encryption/LoadingResult.php

```php
__construct( private JWE $jwe, private int $recipientIndex, private ?JWK $key )
getJwe() JWE
getRecipientIndex() int
getKey() ?JWK
```

## Encryption/Recipient.php

```php
__construct( private array $header, private ?string $encryptedKey )
getHeader() array
getHeaderParameter(string $key)
hasHeaderParameter(string $key) bool
getEncryptedKey() ?string
```

## Encryption/RecipientSpec.php

```php
__construct( public JWK $key, public array $header )
```

## Encryption/Serializer/CompactSerializer.php

```php
displayName() string
name() string
serialize(JWE $jwe, ?int $recipientIndex = null) string
unserialize(string $input) JWE
```

## Encryption/Serializer/JSONFlattenedSerializer.php

```php
displayName() string
name() string
serialize(JWE $jwe, ?int $recipientIndex = null) string
unserialize(string $input) JWE
```

## Encryption/Serializer/JSONGeneralSerializer.php

```php
displayName() string
name() string
serialize(JWE $jwe, ?int $recipientIndex = null) string
unserialize(string $input) JWE
```

## Encryption/Serializer/JWESerializer.php

```php
name() string
displayName() string
serialize(JWE $jws, ?int $recipientIndex = null) string
unserialize(string $input) JWE
```

## Encryption/Serializer/JWESerializerManager.php

```php
__construct(iterable $serializers)
names() array
serialize(string $name, JWE $jws, ?int $recipientIndex = null) string
unserialize(string $input) JWE
unserializeToken(string $input) UnserializationResult
```

## Encryption/Serializer/JWESerializerManagerFactory.php

```php
create(array $names) JWESerializerManager
add(JWESerializer $serializer) void
```

## Encryption/Serializer/UnserializationResult.php

```php
__construct( private JWE $jwe, private string $serializerName )
getJwe() JWE
getSerializerName() string
```

## Encryption/Util/EncryptionAlgorithmManagers.php

```php
check( AlgorithmManager $keyEncryptionAlgorithmManager, AlgorithmManager $contentEncryptionAlgorithmManager, string $caller ) self
split(AlgorithmManager $algorithmManager, string $caller) self
```

## KeyManagement/Analyzer/AlgorithmAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/ESKeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/HSKeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/KeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/KeyAnalyzerManager.php

```php
add(KeyAnalyzer $analyzer) void
analyze(JWK $jwk) MessageBag
```

## KeyManagement/Analyzer/KeyIdentifierAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/KeysetAnalyzer.php

```php
analyze(JWKSet $JWKSet, MessageBag $bag) void
```

## KeyManagement/Analyzer/KeysetAnalyzerManager.php

```php
add(KeysetAnalyzer $analyzer) void
analyze(JWKSet $jwkset) MessageBag
```

## KeyManagement/Analyzer/MLDSAKeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/Message.php

```php
low(string $message) self
medium(string $message) self
high(string $message) self
getMessage() string
getSeverity() string
jsonSerialize() array
```

## KeyManagement/Analyzer/MessageBag.php

```php
add(Message $message) void
all() array
jsonSerialize() array
count() int
getIterator() Traversable
```

## KeyManagement/Analyzer/MixedKeyTypes.php

```php
analyze(JWKSet $jwkset, MessageBag $bag) void
```

## KeyManagement/Analyzer/MixedPublicAndPrivateKeys.php

```php
analyze(JWKSet $jwkset, MessageBag $bag) void
```

## KeyManagement/Analyzer/NoneAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/OKPKeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/OctAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/RsaAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/UsageAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/Analyzer/ZxcvbnKeyAnalyzer.php

```php
analyze(JWK $jwk, MessageBag $bag) void
```

## KeyManagement/JKUFactory.php

```php
loadFromUrl(string $url, array $header = []) JWKSet
```

## KeyManagement/JWKFactory.php

```php
rsa(int $size, array $values = []) JWK
ec(string $curve, array $values = []) JWK
oct(int $size, array $values = []) JWK
okp(string $curve, array $values = []) JWK
mldsa(string $algorithm, array $values = []) JWK
none(array $values = []) JWK
fromJsonObject(#[SensitiveParameter] string $value, bool $unbounded = false) JWK|JWKSet
fromValues(array $values) JWK|JWKSet
fromSecret(string $secret, array $additionalValues = []) JWK
fromCertificateFile(string $file, array $additionalValues = []) JWK
fromKeySet(JWKSet $jwkset, int|string $index) JWK
fromPKCS12CertificateFile(string $file, string $secret = '', array $additionalValues = []) JWK
fromCertificate(string $certificate, array $additionalValues = []) JWK
fromX509Resource(OpenSSLCertificate $res, array $additionalValues = []) JWK
fromKeyFile(string $file, ?string $password = null, array $additionalValues = []) JWK
fromKey(string $key, ?string $password = null, array $additionalValues = []) JWK
fromX5C(array $x5c, array $additionalValues = []) JWK
```

## KeyManagement/JWKFactoryInterface.php

```php
rsa(int $size, array $values = []) JWK
ec(string $curve, array $values = []) JWK
oct(int $size, array $values = []) JWK
okp(string $curve, array $values = []) JWK
mldsa(string $algorithm, array $values = []) JWK
none(array $values = []) JWK
fromJsonObject(string $value) JWK|JWKSet
fromValues(array $values) JWK|JWKSet
fromSecret(string $secret, array $additionalValues = []) JWK
fromCertificateFile(string $file, array $additionalValues = []) JWK
fromKeySet(JWKSet $jwkset, int|string $index) JWK
fromPKCS12CertificateFile(string $file, string $secret = '', array $additionalValues = []) JWK
fromCertificate(string $certificate, array $additionalValues = []) JWK
fromX509Resource(OpenSSLCertificate $res, array $additionalValues = []) JWK
fromKeyFile(string $file, ?string $password = null, array $additionalValues = []) JWK
fromKey(string $key, ?string $password = null, array $additionalValues = []) JWK
fromX5C(array $x5c, array $additionalValues = []) JWK
```

## KeyManagement/KeyConverter/ECKey.php

```php
createFromPEM(string $pem) self
toPublic(self $private) self
toArray()
```

## KeyManagement/KeyConverter/KeyConverter.php

```php
loadKeyFromCertificateFile(string $file) array
loadKeyFromCertificate(string $certificate) array
loadKeyFromX509Resource(OpenSSLCertificate $res) array
loadFromKeyFile(string $file, ?string $password = null) array
loadFromKey(string $key, ?string $password = null) array
loadFromX5C(array $x5c) array
```

## KeyManagement/KeyConverter/RSAKey.php

```php
createFromKeyDetails(array $details) self
createFromPEM(string $pem) self
createFromJWK(JWK $jwk) self
isPublic() bool
toPublic(self $private) self
toArray() array
toJwk() JWK
optimize() void
```

## KeyManagement/UrlKeySetFactoryTrait.php

```php
__construct( private readonly HttpClientInterface $client, private readonly bool $followRedirects = false, private readonly bool $allowLargeKeySets = false, )
```

## KeyManagement/X5UFactory.php

```php
loadFromUrl(string $url, array $header = []) JWKSet
```

## NestedToken/NestedTokenBuilder.php

```php
__construct( private JWEBuilderInterface $jweBuilder, private JWESerializerManager $jweSerializerManager, private JWSBuilderInterface $jwsBuilder, private JWSSerializerManager $jwsSerializerManager )
create( string $payload, array $signatures, string $jws_serialization_mode, array $jweSharedProtectedHeader, array $jweSharedHeader, array $recipients, string $jwe_serialization_mode, ?string $aad = null ) string
```

## NestedToken/NestedTokenBuilderFactory.php

```php
__construct( private readonly JWEBuilderFactory $jweBuilderFactory, private readonly JWESerializerManagerFactory $jweSerializerManagerFactory, private readonly JWSBuilderFactory $jwsBuilderFactory, private readonly JWSSerializerManagerFactory $jwsSerializerManagerFactory )
create( array $jwe_serializers, array $encryptionAlgorithms, array $jws_serializers, array $signatureAlgorithms ) NestedTokenBuilder
```

## NestedToken/NestedTokenBuilderInterface.php

```php
create( string $payload, array $signatures, string $jws_serialization_mode, array $jweSharedProtectedHeader, array $jweSharedHeader, array $recipients, string $jwe_serialization_mode, ?string $aad = null ) string
```

## NestedToken/NestedTokenLoader.php

```php
__construct( private JWELoaderInterface $jweLoader, private JWSLoaderInterface $jwsLoader, private bool $allowUnprotectedContentType = false )
load(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet) JWS
loadAndVerify(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet) LoadingResult
```

## NestedToken/NestedTokenLoaderFactory.php

```php
__construct( private readonly JWELoaderFactory $jweLoaderFactory, private readonly JWSLoaderFactory $jwsLoaderFactory )
create( array $jweSerializers, array $keyEncryptionAlgorithms, array $jweHeaderCheckers, array $jwsSerializers, array $signatureAlgorithms, array $jwsHeaderCheckers, bool $allowUnprotectedContentType = false ) NestedTokenLoader
```

## NestedToken/NestedTokenLoaderInterface.php

```php
loadAndVerify(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet) LoadingResult
load(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet) JWS
```

## Signature/Algorithm/AbstractEdDSA.php

```php
__construct()
isSupported() bool
allowedKeyTypes() array
sign(JWK $key, string $input) string
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
```

## Signature/Algorithm/ECDSA.php

```php
__construct()
allowedKeyTypes() array
sign(JWK $key, string $input) string
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
```

## Signature/Algorithm/ES256.php

```php
name() string
```

## Signature/Algorithm/ES256K.php

```php
name() string
```

## Signature/Algorithm/ES384.php

```php
name() string
```

## Signature/Algorithm/ES512.php

```php
name() string
```

## Signature/Algorithm/Ed25519.php

```php
name() string
```

## Signature/Algorithm/Ed448.php

```php
name() string
```

## Signature/Algorithm/EdDSA.php

```php
name() string
sign(JWK $key, string $input) string
```

## Signature/Algorithm/HMAC.php

```php
allowedKeyTypes() array
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
hash(JWK $key, #[SensitiveParameter] string $input) string
```

## Signature/Algorithm/HS256.php

```php
name() string
```

## Signature/Algorithm/HS384.php

```php
name() string
```

## Signature/Algorithm/HS512.php

```php
name() string
```

## Signature/Algorithm/MLDSA.php

```php
__construct()
isSupported() bool
allowedKeyTypes() array
sign(JWK $key, string $input) string
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
```

## Signature/Algorithm/MLDSA44.php

```php
name() string
```

## Signature/Algorithm/MLDSA65.php

```php
name() string
```

## Signature/Algorithm/MLDSA87.php

```php
name() string
```

## Signature/Algorithm/MacAlgorithm.php

```php
hash(JWK $key, string $input) string
verify(JWK $key, string $input, string $signature) bool
```

## Signature/Algorithm/PS256.php

```php
name() string
```

## Signature/Algorithm/PS384.php

```php
name() string
```

## Signature/Algorithm/PS512.php

```php
name() string
```

## Signature/Algorithm/RS256.php

```php
name() string
```

## Signature/Algorithm/RS384.php

```php
name() string
```

## Signature/Algorithm/RS512.php

```php
name() string
```

## Signature/Algorithm/RSAPKCS1.php

```php
__construct()
allowedKeyTypes() array
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
sign(JWK $key, string $input) string
```

## Signature/Algorithm/RSAPSS.php

```php
allowedKeyTypes() array
verify(JWK $key, #[SensitiveParameter] string $input, string $signature) bool
sign(JWK $key, string $input) string
```

## Signature/Algorithm/SignatureAlgorithm.php

```php
sign(JWK $key, string $input) string
verify(JWK $key, string $input, string $signature) bool
```

## Signature/Algorithm/Util/RSA.php

```php
sign(RSAKey $key, string $message, string $hash, int $mode) string
signWithPSS(RSAKey $key, string $message, string $hash) string
verify( RSAKey $key, #[SensitiveParameter] string $message, string $signature, string $hash, int $mode ) bool
verifyWithPSS( RSAKey $key, #[SensitiveParameter] string $message, string $signature, string $hash ) bool
```

## Signature/JWS.php

```php
__construct( private ?string $payload, private ?string $encodedPayload = null, private bool $isPayloadDetached = false, array $signatures = [] )
getPayload() ?string
isPayloadDetached() bool
getEncodedPayload() ?string
getSignatures() array
getSignature(int $id) Signature
countSignatures() int
split() array
```

## Signature/JWSBuilder.php

```php
__construct( private readonly AlgorithmManager $signatureAlgorithmManager )
getSignatureAlgorithmManager() AlgorithmManager
withPayload(string $payload, bool $isPayloadDetached = false) self
withEncodedPayload(string $payload, bool $isPayloadDetached = false) self
addSignature(JWK $signatureKey, array $protectedHeader, array $header = []) self
build() JWS
```

## Signature/JWSBuilderFactory.php

```php
__construct( private readonly AlgorithmManagerFactory $signatureAlgorithmManagerFactory )
create(array $algorithms) JWSBuilder
```

## Signature/JWSBuilderInterface.php

```php
getSignatureAlgorithmManager() AlgorithmManager
withPayload(string $payload, bool $isPayloadDetached = false) self
withEncodedPayload(string $payload, bool $isPayloadDetached = false) self
addSignature(JWK $signatureKey, array $protectedHeader, array $header = []) self
build() JWS
```

## Signature/JWSLoader.php

```php
__construct( private JWSSerializerManager $serializerManager, private JWSVerifierInterface $jwsVerifier, private ?HeaderCheckerManagerInterface $headerCheckerManager, private int $maxSignatures = self::DEFAULT_MAX_SIGNATURES )
getJwsVerifier() JWSVerifierInterface
getHeaderCheckerManager() ?HeaderCheckerManagerInterface
getSerializerManager() JWSSerializerManager
loadAndVerify( #[SensitiveParameter] string $token, JWK|JWKSet $keys, ?string $payload = null ) LoadingResult
```

## Signature/JWSLoaderFactory.php

```php
__construct( private readonly JWSSerializerManagerFactory $jwsSerializerManagerFactory, private readonly JWSVerifierFactory $jwsVerifierFactory, private readonly HeaderCheckerManagerFactory $headerCheckerManagerFactory )
create( array $serializers, array $algorithms, array $headerCheckers = [], int $maxSignatures = JWSLoader::DEFAULT_MAX_SIGNATURES ) JWSLoader
```

## Signature/JWSLoaderInterface.php

```php
getJwsVerifier() JWSVerifierInterface
getHeaderCheckerManager() ?HeaderCheckerManagerInterface
getSerializerManager() JWSSerializerManager
loadAndVerify(string $token, JWK|JWKSet $keys, ?string $payload = null) LoadingResult
```

## Signature/JWSTokenSupport.php

```php
supports(JWT $jwt) bool
retrieveTokenHeaders(JWT $jwt, int $index) TokenHeaders
```

## Signature/JWSVerifier.php

```php
__construct( private AlgorithmManager $signatureAlgorithmManager )
getSignatureAlgorithmManager() AlgorithmManager
verifyWithKey(JWS $jws, JWK $jwk, int $signature, ?string $detachedPayload = null) bool
verify( JWS $jws, JWK|JWKSet $keys, int $signatureIndex, ?string $detachedPayload = null, ?callable $onError = null ) VerificationResult
```

## Signature/JWSVerifierFactory.php

```php
__construct( private readonly AlgorithmManagerFactory $algorithmManagerFactory )
create(array $algorithms) JWSVerifier
```

## Signature/JWSVerifierInterface.php

```php
getSignatureAlgorithmManager() AlgorithmManager
verifyWithKey(JWS $jws, JWK $jwk, int $signature, ?string $detachedPayload = null) bool
verify( JWS $jws, JWK|JWKSet $keys, int $signatureIndex, ?string $detachedPayload = null, ?callable $onError = null ) VerificationResult
```

## Signature/LoadingResult.php

```php
__construct( private JWS $jws, private int $signatureIndex, private JWK $key )
getJws() JWS
getSignatureIndex() int
getKey() JWK
```

## Signature/Serializer/CompactSerializer.php

```php
displayName() string
name() string
serialize(JWS $jws, ?int $signatureIndex = null) string
unserialize(#[SensitiveParameter] string $input) JWS
```

## Signature/Serializer/JSONFlattenedSerializer.php

```php
displayName() string
name() string
serialize(JWS $jws, ?int $signatureIndex = null) string
unserialize(#[SensitiveParameter] string $input) JWS
```

## Signature/Serializer/JSONGeneralSerializer.php

```php
displayName() string
name() string
serialize(JWS $jws, ?int $signatureIndex = null) string
unserialize(#[SensitiveParameter] string $input) JWS
```

## Signature/Serializer/JWSSerializer.php

```php
name() string
displayName() string
serialize(JWS $jws, ?int $signatureIndex = null) string
unserialize(string $input) JWS
```

## Signature/Serializer/JWSSerializerManager.php

```php
__construct(iterable $serializers)
list() array
serialize(string $name, JWS $jws, ?int $signatureIndex = null) string
unserialize(#[SensitiveParameter] string $input) JWS
unserializeToken(#[SensitiveParameter] string $input) UnserializationResult
```

## Signature/Serializer/JWSSerializerManagerFactory.php

```php
create(array $names) JWSSerializerManager
add(JWSSerializer $serializer) void
```

## Signature/Serializer/UnserializationResult.php

```php
__construct( private JWS $jws, private string $serializerName )
getJws() JWS
getSerializerName() string
```

## Signature/Signature.php

```php
__construct( private string $signature, private array $protectedHeader, private ?string $encodedProtectedHeader, private array $header )
getProtectedHeader() array
getHeader() array
getEncodedProtectedHeader() ?string
getProtectedHeaderParameter(string $key)
hasProtectedHeaderParameter(string $key) bool
getHeaderParameter(string $key)
hasHeaderParameter(string $key) bool
getSignature() string
```

## Signature/SignatureSpec.php

```php
__construct( public JWK $key, public MacAlgorithm|SignatureAlgorithm $algorithm, public array $protectedHeader, public array $header )
isPayloadEncoded() bool
```

## Signature/VerificationResult.php

```php
success(int $signatureIndex, JWK $key) self
failure(int $signatureIndex) self
isVerified() bool
getSignatureIndex() int
getKey() ?JWK
```
