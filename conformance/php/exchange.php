<?php
declare(strict_types=1);
// Run with a private temporary directory. Generated keys never enter fixtures.
require __DIR__.'/vendor/autoload.php';
use Jose\Component\Core\{AlgorithmManager,JWK};
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\{JWSBuilder,JWSVerifier};
use Jose\Component\Encryption\{JWEBuilder,JWEDecrypter};

function exchange(array $row, ?string $input=null): string|bool {
    ['alg'=>$alg,'enc'=>$enc,'key'=>$values,'format'=>$format,'payload'=>$payload]=$row;
    $key=new JWK($values);
    $class=str_replace(['-','+'],'',$alg);
    $scope=$enc?'Encryption':'Signature';
    $serializer='Jose\\Component\\'.$scope.'\\Serializer\\'.['Compact','JSONFlattened','JSONGeneral'][$format].'Serializer';
    $wire=new $serializer();
    if (!$enc) {
        $name='Jose\\Component\\Signature\\Algorithm\\'.$class;
        $manager=new AlgorithmManager([new $name()]);
        if ($input!==null) {
            $msg=$wire->unserialize($input);
            $detached=$row['detached'] || ($format===0 && $payload==='') ? $payload : null;
            return (new JWSVerifier($manager))->verifyWithKey($msg,$key,0,$detached) && ($msg->getPayload()??$detached)===$payload;
        }
        $headers=['alg'=>$alg];
        if ($row['unencoded']) {$headers+=['b64'=>false,'crit'=>['b64']];}
        $msg=(new JWSBuilder($manager))->withPayload($payload,$row['detached'])->addSignature($key,$headers)->build();
    } else {
        $name='Jose\\Component\\Encryption\\Algorithm\\KeyEncryption\\'.ucfirst($class);
        $cipher='Jose\\Component\\Encryption\\Algorithm\\ContentEncryption\\'.str_replace('-','',$enc);
        $km=new AlgorithmManager([new $name()]);
        $cm=new AlgorithmManager([new $cipher()]);
        if ($input!==null) {
            $res=(new JWEDecrypter($km,$cm))->decrypt($wire->unserialize($input),$key,0);
            return $res->isDecrypted() && $res->getJwe()->getPayload()===$payload;
        }
        $msg=(new JWEBuilder($km,$cm))->withPayload($payload)->withSharedProtectedHeader(['alg'=>$alg,'enc'=>$enc])->addRecipient($key->toPublic())->build();
    }
    return $wire->serialize($msg,$format===2?null:0);
}
if (($argv[1]??'')==='verify') {
    $n=$bad=0;
    while ($line=fgets(STDIN)) {
        $row=json_decode($line,true,flags:JSON_THROW_ON_ERROR);
        try {$ok=exchange($row,$row['reply']);} catch(Throwable) {$ok=false;}
        if (!$ok) {fwrite(STDERR,"Rejected ".$row['id']."\n");$bad++;}
        $n++;
    }
    fwrite(STDERR,"Checked $n replies, $bad rejected\n");exit($n===0||$bad?1:0);
}
$f=new JWKFactory();
$rsa=$f->rsa(2048);
$ec=$f->ec('P-256');
$sign=['HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','ES256K','Ed25519','Ed448','ML-DSA-44','ML-DSA-65','ML-DSA-87'];
$wrap=['dir','RSA-OAEP','RSA-OAEP-256','ECDH-ES'];
foreach ([128,192,256] as $i=>$size) {
    array_push($wrap,"A{$size}KW","A{$size}GCMKW","ECDH-ES+A{$size}KW",'PBES2-HS'.[256,384,512][$i]."+A{$size}KW");
}
// PHP accepts both halves of the ES256K S range. Exercise both with
// ordinary signatures from the provider, always using fixed 64-byte JOSE form.
$key=$f->ec('secp256k1')->all();
$seen=[];
for ($i=0; $i<128 && count($seen)<2; $i++) {
    $row=['id'=>"ES256K/range/$i",'alg'=>'ES256K','key'=>$key,'enc'=>'','format'=>0,
          'payload'=>'range','unencoded'=>false,'detached'=>false];
    $token=exchange($row);
    $signature=base64_decode(strtr(explode('.', $token)[2], '-_', '+/'), true);
    if (strlen($signature)!==64 || !exchange($row,$token)) {
        throw new RuntimeException('Unexpected ES256K signature');
    }
    $upper=strcmp(bin2hex(substr($signature,32)), '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0')>0;
    if (!isset($seen[(int)$upper])) {
        echo json_encode($row+['token'=>$token,'accept'=>true],JSON_THROW_ON_ERROR),"\n";
        $seen[(int)$upper]=true;
    }
}
if (count($seen)!==2) {throw new RuntimeException('Expected both ES256K ranges');}
$skipped=[];
for ($i=0;$i<2400; $i++) {
    $alg=($i<3*count($sign))?$sign[intdiv($i,3)]:($i<3*(count($sign)+count($wrap)*6)?$wrap[intdiv($i-3*count($sign),18)]:$sign[intdiv($i,3)%3]);
    $format=$i%3;
    $enc=in_array($alg,$wrap,true)?['A128GCM','A192GCM','A256GCM','A128CBC-HS256','A192CBC-HS384','A256CBC-HS512'][intdiv($i-3*count($sign),3)%6]:'';
    $id="$alg/$enc/$format/$i";
    $payload=['','雪🔑',"a\u{0000}b","\n",'{"a":[1,{},null]}',str_repeat('à',$i%256),"test.$i"][(intdiv($i,7)+$i)%7];
    try {
        $key=match(true) {
            str_starts_with($alg,'RS'),str_starts_with($alg,'PS')=>$rsa,
            str_starts_with($alg,'ECDH')=>$format===0 && $enc==='A128GCM'?$ec:$f->okp('X25519'),
            $alg==='ES256'=>$ec,$alg==='ES256K'=>$f->ec('secp256k1'),
            $alg==='ES384'=>$f->ec('P-384'),$alg==='ES512'=>$f->ec('P-521'),
            str_starts_with($alg,'Ed')=>$f->okp($alg),
            str_starts_with($alg,'ML')=>$f->mldsa($alg),
            $alg==='dir'=>$f->oct((int)substr($enc,1,3)*(str_contains($enc,'CBC')?2:1)),
            str_starts_with($alg,'A')=>$f->oct((int)substr($alg,1,3)),
            default=>$f->oct(512)
        };
        $key=$key->all();
        $unencoded=$i>=360 && intdiv($i,9)%2===1;
        $detached=$i>=360 && intdiv($i,18)%2===1;
        if ($unencoded && !$detached && !$format) {$payload="order-$i";}
        $row=compact('id','alg','enc','key','format','payload','detached','unencoded');
        $token=exchange($row);
        if ($i>=360 && $i%2===0) {
            if (!$format) {
                $parts=explode('.',$token);
                $parts[2][0]=$parts[2][0]==='A'?'B':'A';
                $token=implode('.',$parts);
            } else {
                $d=json_decode($token,true);
                if ($format===1) {$d['signature']='AA';} else {$d['signatures'][0]['signature']='AA';}
                $token=json_encode($d);
            }
        }
        try {$accept=exchange($row,$token);}catch(Throwable){$accept=false;}
        echo json_encode($row+compact('token','accept'),JSON_THROW_ON_ERROR),"\n";
        if ($enc) {
            $id.='/changed-tag';
            if ($format===0) {
                $parts=explode('.',$token);
                $parts[4][0]=$parts[4][0]==='A'?'B':'A';
                $token=implode('.',$parts);
            } else {
                $d=json_decode($token,true);
                $d['tag'][0]=$d['tag'][0]==='A'?'B':'A';
                $token=json_encode($d,JSON_THROW_ON_ERROR);
            }
            $row['id']=$id;
            try {$accept=exchange($row,$token);}catch(Throwable){$accept=false;}
            echo json_encode($row+compact('token','accept'),JSON_THROW_ON_ERROR),"\n";
        }
    } catch(Throwable $e) {$skipped[$alg.' '.get_class($e)]=true;}
}
foreach (array_keys($skipped) as $error) fwrite(STDERR,"Unavailable: $error\n");
