<?php
declare(strict_types=1);
require __DIR__ . '/app/bootstrap.php';

header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

if (!is_installed()) {
    header('Location: install.php');
    exit;
}
$v = (string)@filemtime(__DIR__ . '/assets/app.js');
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Cloudflare Cache Purge</title>
<link rel="stylesheet" href="assets/app.css?v=<?= $v ?>">
</head>
<body>
<header>
  <span class="dot"></span>
  <h1>Cache Purge</h1>
  <nav id="nav"></nav>
  <span class="spacer"></span>
  <span id="who" class="muted small"></span>
  <button id="logout" class="link small hidden">Sign out</button>
</header>
<div id="alerts"></div>
<div id="root"><p class="muted" style="padding:24px">Loading…</p></div>
<div id="modal" class="modal hidden"><div class="modal-box" id="modalBox"></div></div>
<script src="assets/app.js?v=<?= $v ?>"></script>
</body>
</html>
