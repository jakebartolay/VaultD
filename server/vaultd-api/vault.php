<?php
declare(strict_types=1);

require __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function respond(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function clean_vault_id(string $value): string
{
    $value = trim($value);
    if ($value === '' || strlen($value) > 120 || !preg_match('/^[a-zA-Z0-9._-]+$/', $value)) {
        respond(422, ['ok' => false, 'error' => 'Invalid vault ID. Use letters, numbers, dot, dash, or underscore.']);
    }

    return $value;
}

try {
    $pdo = db();

    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        $vaultId = clean_vault_id((string) ($_GET['vault_id'] ?? ''));
        $stmt = $pdo->prepare('SELECT vault_id, meta_json, data_json, updated_at FROM vaults WHERE vault_id = ? LIMIT 1');
        $stmt->execute([$vaultId]);
        $row = $stmt->fetch();

        if (!$row) {
            respond(404, ['ok' => false, 'error' => 'Vault not found.']);
        }

        respond(200, [
            'ok' => true,
            'vault' => [
                'vaultId' => $row['vault_id'],
                'meta' => json_decode($row['meta_json'], true),
                'data' => json_decode($row['data_json'], true),
                'updatedAt' => $row['updated_at'],
            ],
        ]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode((string) file_get_contents('php://input'), true);
        if (!is_array($input)) {
            respond(400, ['ok' => false, 'error' => 'Invalid JSON body.']);
        }

        $vaultId = clean_vault_id((string) ($input['vaultId'] ?? ''));
        $meta = $input['meta'] ?? null;
        $data = $input['data'] ?? null;

        if (!is_array($meta) || !is_array($data)) {
            respond(422, ['ok' => false, 'error' => 'Missing encrypted vault payload.']);
        }

        $metaJson = json_encode($meta, JSON_UNESCAPED_SLASHES);
        $dataJson = json_encode($data, JSON_UNESCAPED_SLASHES);

        $stmt = $pdo->prepare(
            'INSERT INTO vaults (vault_id, meta_json, data_json)
             VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE meta_json = VALUES(meta_json), data_json = VALUES(data_json)'
        );
        $stmt->execute([$vaultId, $metaJson, $dataJson]);

        respond(200, ['ok' => true, 'vaultId' => $vaultId]);
    }

    respond(405, ['ok' => false, 'error' => 'Method not allowed.']);
} catch (Throwable $error) {
    respond(500, ['ok' => false, 'error' => 'Server error: ' . $error->getMessage()]);
}
