<?php

// Runs every case in ../cases through web-token/jwt-library and writes ../fixtures/<group>.json with a
// provenance header. Replace the dispatch with the package's calls.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

foreach (glob($casesDir . '/*.json') ?: [] as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = ['id' => $case['id'], 'out' => dispatch($case)];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents("$outDir/$group.json", json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
}


function dispatch(array $case): array
{
    $alg = $case['alg'];
    $class = 'Jose\\Component\\Signature\\Algorithm\\' . $alg;
    $key = new Jose\Component\Core\JWK(['kty'=>'oct','k'=>rtrim(strtr(base64_encode(str_repeat('x',64)), '+/', '-_'), '=')]);
    $manager = new Jose\Component\Core\AlgorithmManager([new $class()]);
    $jws = (new Jose\Component\Signature\JWSBuilder($manager))->withPayload($case['payload'])->addSignature($key, ['alg'=>$alg])->build();
    return ['thumbprint'=>$key->thumbprint('sha256'), 'payload'=>$case['payload'], 'alg'=>$alg,
        'token'=>(new Jose\Component\Signature\Serializer\CompactSerializer())->serialize($jws,0)];
}
