<?php
// The compiler validates the grammar. This walker reads PHP lexical tokens only.
function inspect_source(string $source): array {
    $symbols = $imports = $calls = $interfaces = $tests = $flows = $diagnostics = [];
    try {
        $tokens = array_values(array_filter(PhpToken::tokenize($source, TOKEN_PARSE),
            fn($token) => !$token->isIgnorable()));
    } catch (ParseError $error) {
        $diagnostics[] = ['line' => $error->getLine(), 'reason' => 'PHP ParseError'];
        return compact('symbols','imports','calls','interfaces','tests','flows','diagnostics');
    }
    $depth = 0;
    $stack = [];
    $pending = [];
    $namespace = '';
    $aliases = [];
    $decisions = [T_IF, T_ELSEIF, T_FOR, T_FOREACH, T_WHILE, T_CATCH, T_CASE];
    $types = [T_CLASS, T_INTERFACE, T_TRAIT, T_ENUM, T_FUNCTION];
    $qualified = [T_STRING,T_NAME_FULLY_QUALIFIED,T_NAME_QUALIFIED,T_NAME_RELATIVE];
    $include = [T_INCLUDE,T_INCLUDE_ONCE,T_REQUIRE,T_REQUIRE_ONCE];
    $testsInFile = false;
    $length = count($tokens);
    for ($i = 0; $i < $length; ++$i) {
        $token = $tokens[$i]; $text = $token->text; $id = $token->id; $line = $token->line;
        $prev = $tokens[$i-1] ?? null; $next = $tokens[$i+1] ?? null;
        if ($id === T_NAMESPACE && $next && in_array($next->id,$qualified,true)) $namespace = $next->text;
        if ($id === T_USE && $next && in_array($next->id,$qualified,true) && !$stack &&
            in_array(($tokens[$i+2]->text ?? ''),[';',',','as'],true)) {
            $imports[] = ['name' => $next->text, 'line' => $line, 'kind' => 'namespace use'];
            $parts = explode('\\', $next->text);
            $alias = ($tokens[$i+2]->id ?? null) === T_AS ? ($tokens[$i+3]->text ?? '') : end($parts);
            $aliases[strtolower($alias)] = ltrim($next->text,'\\');
        }
        if ($id === T_NEW && $next && in_array($next->id, [T_STRING,T_NAME_QUALIFIED,T_NAME_FULLY_QUALIFIED], true)) {
            $ref = $next->text;
            if ($next->id !== T_NAME_FULLY_QUALIFIED)
                $ref = $aliases[strtolower($ref)] ?? ($namespace ? $namespace . '\\' . $ref : $ref);
            $imports[] = ['name'=>ltrim($ref,'\\'),'kind'=>'class reference','line'=>$line];
        }
        if ($id === T_EXTENDS && $next && preg_match('/(^|\\\\)TestCase$/',$next->text)) $testsInFile = true;
        $scope = $stack ? end($stack)['symbol'] : null;
        $caller = $scope !== null ? $symbols[$scope]['name'] : '<module>';
        if (in_array($id,$types,true) && $prev?->id !== T_DOUBLE_COLON) {
            $j = $i+1;
            if (($tokens[$j]->text ?? '') === '&') ++$j;
            $name = ($tokens[$j]->id ?? null) === T_STRING ? $tokens[$j]->text : '<anonymous>';
            $kind = strtolower(substr(token_name($id),2));
            if ($scope !== null && $id === T_FUNCTION && in_array($symbols[$scope]['kind'],['class','trait','enum','interface'],true))
                $kind = 'method';
            $full = $scope !== null ? $caller . '::' . $name : ($namespace ? $namespace . '\\' : '') . $name;
            $symbol = ['kind' => $kind, 'name' => $full, 'line' => $line];
            if ($id === T_FUNCTION) $symbol['decisions'] = 0;
            $symbols[] = $symbol;
            $pending = ['symbol' => array_key_last($symbols)];
            if ($kind === 'method' && $testsInFile && str_starts_with($name,'test'))
                $tests[] = ['kind'=>'PHPUnit method candidate','name'=>$full,'line'=>$line];
        }
        if ($id === ord('{') || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            ++$depth;
            if ($pending) { $stack[] = $pending + ['depth'=>$depth]; $pending = []; }
        } elseif ($id === ord('}')) {
            if ($stack && end($stack)['depth'] === $depth) array_pop($stack);
            --$depth;
        } elseif ($id === ord(';')) {
            $pending = [];
        } elseif ($scope !== null && isset($symbols[$scope]['decisions']) && in_array($id,$decisions,true)) {
            ++$symbols[$scope]['decisions'];
        }
        if (in_array($id,$include,true)) {
            $j = $i+1;
            if (($tokens[$j]->text ?? '') === '(') ++$j;
            $anchored = ($tokens[$j]->id ?? null) === T_DIR && ($tokens[$j+1]->text ?? '') === '.';
            if ($anchored) $j += 2;
            if (($tokens[$j]->id ?? null) === T_CONSTANT_ENCAPSED_STRING &&
                in_array(($tokens[$j+1]->text ?? ''),[';',')'],true)) {
                $literal = substr($tokens[$j]->text,1,-1);
                if (preg_match('~^[/a-zA-Z0-9._-]+$~D',$literal))
                    $imports[] = ['name'=>$literal,'line'=>$line,'kind'=>$anchored ? '__DIR__ include' : 'include'];
            }
        }
        if (in_array($id,$qualified,true) && $next?->text === '(' &&
            $prev?->id !== T_FUNCTION && $prev?->text !== '&') {
            $member = in_array($prev?->id,[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON],true);
            $receiver = $tokens[$i-2] ?? null;
            $name = $member ? ((in_array($receiver?->id,[T_VARIABLE,...$qualified],true) ? $receiver->text : '<expression>') . $prev->text . $text) : $text;
            $calls[] = compact('name','line','caller');
            $tail = strtolower(ltrim($text,'\\'));
            $kind = match(true) {
                !$member && $tail === 'register_rest_route' => 'WordPress REST route registration',
                !$member && in_array($tail,['add_action','add_filter','do_action','apply_filters'],true) => 'WordPress hook call',
                !$member && in_array($tail,['wp_remote_get','wp_remote_post','wp_remote_request'],true) => 'WordPress HTTP API call',
                $receiver?->text === '$wpdb' && $member => 'WordPress database API candidate',
                !$member && in_array($tail,['mysqli_query','pg_query','pdo'],true) => 'database API candidate',
                default => null
            };
            if ($kind !== null) {
                $interface = compact('kind','name','line');
                if ($tail === 'register_rest_route' && ($tokens[$i+2]->id ?? null) === T_CONSTANT_ENCAPSED_STRING &&
                    ($tokens[$i+3]->text ?? '') === ',' && ($tokens[$i+4]->id ?? null) === T_CONSTANT_ENCAPSED_STRING &&
                    ($tokens[$i+5]->text ?? '') === ',') {
                    $route = '/' . trim(substr($tokens[$i+2]->text,1,-1),'/') . '/' . ltrim(substr($tokens[$i+4]->text,1,-1),'/');
                    if (preg_match('~^/[A-Za-z0-9_./:{}-]{1,180}$~D',$route)) $interface['route'] = $route;
                }
                $interfaces[] = $interface;
            }
            if (($tokens[$i+2]->id ?? null) === T_VARIABLE && in_array(($tokens[$i+3]->text ?? ''),[',',')'],true))
                $flows[] = ['from'=>$tokens[$i+2]->text,'to'=>$name,'caller'=>$caller,'line'=>$line];
        }
    }
    return compact('symbols','imports','calls','interfaces','tests','flows','diagnostics');
}
$files = json_decode(file_get_contents('php://stdin'), true, flags: JSON_THROW_ON_ERROR);
$modules = [];
foreach ($files as $path => $source) $modules[$path] = inspect_source($source);
echo json_encode(['version'=>PHP_VERSION,'modules'=>(object)$modules], JSON_THROW_ON_ERROR);
