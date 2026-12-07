<?php

// Runs every case in ../cases through laravel/socialite, socialiteproviders/manager,
// and the pinned SocialiteProviders/* drivers, writing ../fixtures/<group>.json with
// a provenance header.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store as SessionStore;
use Laravel\Socialite\Two\AbstractProvider as SocialiteOAuth2Provider;
use Laravel\Socialite\Two\FacebookProvider;
use Laravel\Socialite\Two\GithubProvider;
use Laravel\Socialite\Two\GoogleProvider;
use Laravel\Socialite\Two\SlackOpenIdProvider;
use Laravel\Socialite\Two\SlackProvider;
use League\OAuth1\Client\Credentials\ClientCredentials;
use League\OAuth1\Client\Credentials\TemporaryCredentials;
use League\OAuth1\Client\Credentials\TokenCredentials;
use League\OAuth1\Client\Server\Twitter as TwitterServer;
use League\OAuth1\Client\Signature\HmacSha1Signature;
use SocialiteProviders\Azure\Provider as AzureProvider;
use SocialiteProviders\Discord\Provider as DiscordProvider;
use SocialiteProviders\GitLab\Provider as GitLabProvider;
use SocialiteProviders\Manager\Config as ManagerConfig;
use SocialiteProviders\Manager\OAuth2\AbstractProvider as ManagerOAuth2Provider;
use SocialiteProviders\Okta\Provider as OktaProvider;
use SocialiteProviders\Twitch\Provider as TwitchProvider;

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

/** @param array<string, mixed> $case */
function dispatch(array $case): mixed
{
    return match ($case['fn']) {
        'oauth2_auth_url' => runOAuth2AuthUrl($case),
        'twitter_oauth1_urls' => runTwitterOAuth1Urls($case),
        'map_user' => runMapUser($case),
        'oauth1_sign' => runOAuth1Sign($case),
        'facebook_appsecret_proof' => runFacebookAppSecretProof($case),
        'azure_logout_url' => runAzureLogoutUrl($case),
        'okta_logout_url' => runOktaLogoutUrl($case),
        'parse_approved_scopes' => runParseApprovedScopes($case),
        'oauth2_token_fields' => runOAuth2TokenFields($case),
        default => throw new InvalidArgumentException("unknown fn {$case['fn']}"),
    };
}

function makeRequest(?string $pkceVerifier = null): Request
{
    $request = Request::create('https://app.example.test/login', 'GET');
    $session = new SessionStore('conformance', new ArraySessionHandler(120));
    if ($pkceVerifier !== null) {
        $session->put('code_verifier', $pkceVerifier);
    }
    $request->setLaravelSession($session);

    return $request;
}

/** @param array<string, mixed> $extraConfig */
function buildOAuth2Provider(
    string $driver,
    string $clientId,
    string $clientSecret,
    string $redirect,
    array $extraConfig = [],
    ?string $pkceVerifier = null,
): SocialiteOAuth2Provider {
    $request = makeRequest($pkceVerifier);

    $provider = match ($driver) {
        'google' => new GoogleProvider($request, $clientId, $clientSecret, $redirect),
        'github' => new GithubProvider($request, $clientId, $clientSecret, $redirect),
        'slack' => new SlackProvider($request, $clientId, $clientSecret, $redirect),
        'slack-openid' => new SlackOpenIdProvider($request, $clientId, $clientSecret, $redirect),
        'facebook' => new FacebookProvider($request, $clientId, $clientSecret, $redirect),
        'azure' => new AzureProvider($request, $clientId, $clientSecret, $redirect),
        'okta' => new OktaProvider($request, $clientId, $clientSecret, $redirect),
        'gitlab' => new GitLabProvider($request, $clientId, $clientSecret, $redirect),
        'twitch' => new TwitchProvider($request, $clientId, $clientSecret, $redirect),
        'discord' => new DiscordProvider($request, $clientId, $clientSecret, $redirect),
        default => throw new InvalidArgumentException("unknown oauth2 driver $driver"),
    };

    if ($provider instanceof ManagerOAuth2Provider) {
        $provider->setConfig(new ManagerConfig($clientId, $clientSecret, $redirect, $extraConfig));
    }

    return $provider;
}

/** @param array<string, mixed> $case */
function runOAuth2AuthUrl(array $case): array
{
    $pkceVerifier = $case['pkce_verifier'] ?? null;
    $provider = buildOAuth2Provider(
        (string) $case['driver'],
        (string) $case['client_id'],
        (string) $case['client_secret'],
        (string) $case['redirect'],
        is_array($case['config'] ?? null) ? $case['config'] : [],
        is_string($pkceVerifier) ? $pkceVerifier : null,
    );

    if (is_string($pkceVerifier)) {
        $provider->enablePKCE();
    }

    if (isset($case['set_scopes']) && is_array($case['set_scopes'])) {
        $provider->setScopes($case['set_scopes']);
    }
    if (isset($case['add_scopes']) && is_array($case['add_scopes'])) {
        $provider->scopes($case['add_scopes']);
    }
    if (isset($case['params']) && is_array($case['params'])) {
        $provider->with($case['params']);
    }

    $options = is_array($case['options'] ?? null) ? $case['options'] : [];
    if ($provider instanceof SlackProvider && ($options['as_bot_user'] ?? false) === true) {
        $provider->asBotUser();
    }
    if ($provider instanceof FacebookProvider) {
        if (($options['as_popup'] ?? false) === true) {
            $provider->asPopup();
        }
        if (($options['re_request'] ?? false) === true) {
            $provider->reRequest();
        }
        if (isset($options['graph_version']) && is_string($options['graph_version'])) {
            $provider->usingGraphVersion($options['graph_version']);
        }
    }
    if ($provider instanceof DiscordProvider && ($options['with_consent'] ?? false) === true) {
        $provider->withConsent();
    }

    $getAuthUrl = new ReflectionMethod($provider, 'getAuthUrl');
    $getTokenUrl = new ReflectionMethod($provider, 'getTokenUrl');

    $authUrl = (string) $getAuthUrl->invoke($provider, (string) $case['state']);
    $tokenUrl = (string) $getTokenUrl->invoke($provider);

    $parsed = parse_url($authUrl);
    $query = [];
    if (isset($parsed['query'])) {
        parse_str($parsed['query'], $query);
    }

    return [
        'auth_url' => $authUrl,
        'base_url' => ($parsed['scheme'] ?? '') . '://' . ($parsed['host'] ?? '') . ($parsed['path'] ?? ''),
        'query' => $query,
        'token_url' => $tokenUrl,
        'scopes' => $provider->getScopes(),
    ];
}

/** @param array<string, mixed> $case */
function runTwitterOAuth1Urls(array $case): array
{
    $config = [
        'identifier' => 'twitter-key',
        'secret' => 'twitter-secret',
        'callback_uri' => 'https://app.example.test/login/service/twitter/callback',
    ];
    if (isset($case['scope']) && is_string($case['scope'])) {
        $config['scope'] = $case['scope'];
    }
    $server = new TwitterServer($config);

    $temp = new TemporaryCredentials();
    $temp->setIdentifier((string) $case['temp_token']);
    $temp->setSecret('temp-secret');

    return [
        'request_token_url' => $server->urlTemporaryCredentials(),
        'authorize_url' => $server->getAuthorizationUrl($temp),
        'access_token_url' => $server->urlTokenCredentials(),
        'user_details_url' => $server->urlUserDetails(),
    ];
}

/** @param array<string, mixed> $case */
function runMapUser(array $case): array
{
    $driver = (string) $case['driver'];
    $raw = is_array($case['raw'] ?? null) ? $case['raw'] : [];

    if ($driver === 'twitter') {
        $server = new TwitterServer([
            'identifier' => 'twitter-key',
            'secret' => 'twitter-secret',
            'callback_uri' => 'https://app.example.test/login/service/twitter/callback',
        ]);
        $token = new TokenCredentials();
        $token->setIdentifier('access-tok');
        $token->setSecret('access-sec');
        $user = $server->userDetails($raw, $token);

        return [
            'id' => $user->uid !== null ? (string) $user->uid : null,
            'nickname' => $user->nickname,
            'name' => $user->name,
            'email' => $user->email,
            'avatar' => $user->imageUrl,
        ];
    }

    $provider = buildOAuth2Provider(
        $driver,
        'client-id',
        'client-secret',
        'https://app.example.test/callback',
        is_array($case['config'] ?? null) ? $case['config'] : [],
    );

    $mapUser = new ReflectionMethod($provider, 'mapUserToObject');
    $user = $mapUser->invoke($provider, $raw);

    return [
        'id' => $user->getId() !== null ? (string) $user->getId() : null,
        'nickname' => $user->getNickname(),
        'name' => $user->getName(),
        'email' => $user->getEmail(),
        'avatar' => $user->getAvatar(),
        'raw' => $user->getRaw(),
    ];
}

/** @param array<string, mixed> $case */
function runOAuth1Sign(array $case): array
{
    $clientCreds = new ClientCredentials();
    $clientCreds->setIdentifier('unused');
    $clientCreds->setSecret((string) $case['consumer_secret']);

    $signature = new HmacSha1Signature($clientCreds);
    if (isset($case['token_secret']) && is_string($case['token_secret'])) {
        $tokCreds = new TokenCredentials();
        $tokCreds->setIdentifier('unused');
        $tokCreds->setSecret($case['token_secret']);
        $signature->setCredentials($tokCreds);
    }

    $sig = $signature->sign(
        (string) $case['uri'],
        is_array($case['parameters'] ?? null) ? $case['parameters'] : [],
        (string) $case['method'],
    );

    return [
        'method' => $signature->method(),
        'signature' => $sig,
    ];
}

/** @param array<string, mixed> $case */
function runFacebookAppSecretProof(array $case): array
{
    return [
        'appsecret_proof' => hash_hmac('sha256', (string) $case['token'], (string) $case['client_secret']),
    ];
}

/** @param array<string, mixed> $case */
function runAzureLogoutUrl(array $case): array
{
    $provider = buildOAuth2Provider(
        'azure',
        'azure-client',
        'azure-secret',
        'https://app.example.test/callback',
        ['tenant' => (string) $case['tenant']],
    );
    assert($provider instanceof AzureProvider);
    $redirect = $case['post_logout_redirect_uri'] ?? null;

    return [
        'logout_url' => $provider->getLogoutUrl(is_string($redirect) ? $redirect : null),
    ];
}

/** @param array<string, mixed> $case */
function runOktaLogoutUrl(array $case): array
{
    $cfg = ['base_url' => (string) $case['base_url']];
    if (isset($case['auth_server_id']) && is_string($case['auth_server_id'])) {
        $cfg['auth_server_id'] = $case['auth_server_id'];
    }
    $provider = buildOAuth2Provider(
        'okta',
        'okta-client',
        'okta-secret',
        'https://app.example.test/callback',
        $cfg,
    );
    assert($provider instanceof OktaProvider);

    return [
        'logout_url' => $provider->getLogoutUrl(
            (string) $case['id_token'],
            is_string($case['post_logout_redirect_uri'] ?? null) ? $case['post_logout_redirect_uri'] : null,
            is_string($case['state'] ?? null) ? $case['state'] : null,
        ),
    ];
}

/** @param array<string, mixed> $case */
function runParseApprovedScopes(array $case): array
{
    $driver = (string) $case['driver'];
    $provider = buildOAuth2Provider(
        $driver,
        'client',
        'secret',
        'https://app.example.test/callback',
    );
    $body = is_array($case['body'] ?? null) ? $case['body'] : [];

    if ($provider instanceof ManagerOAuth2Provider) {
        $parse = new ReflectionMethod($provider, 'parseApprovedScopes');
        $scopes = $parse->invoke($provider, $body);
    } else {
        $sepProp = new ReflectionProperty($provider, 'scopeSeparator');
        $sep = (string) $sepProp->getValue($provider);
        $raw = $body['scope'] ?? '';
        $scopes = is_array($raw) ? $raw : ($raw === '' ? [] : explode($sep, (string) $raw));
    }

    return [
        'approved_scopes' => array_values($scopes),
    ];
}

/** @param array<string, mixed> $case */
function runOAuth2TokenFields(array $case): array
{
    $driver = (string) $case['driver'];
    $pkceVerifier = isset($case['pkce_verifier']) && is_string($case['pkce_verifier'])
        ? $case['pkce_verifier']
        : null;
    $provider = buildOAuth2Provider(
        $driver,
        (string) $case['client_id'],
        (string) $case['client_secret'],
        (string) $case['redirect'],
        is_array($case['config'] ?? null) ? $case['config'] : [],
        $pkceVerifier,
    );
    if ($pkceVerifier !== null) {
        $provider->enablePKCE();
    }
    if (isset($case['parameters']) && is_array($case['parameters'])) {
        $provider->with($case['parameters']);
    }
    $getTokenFields = new ReflectionMethod($provider, 'getTokenFields');
    /** @var array<string, string> $fields */
    $fields = $getTokenFields->invoke($provider, (string) $case['code']);

    return [
        'fields' => $fields,
    ];
}
