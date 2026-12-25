<?php
require 'inc.php';
exiger_connexion();
$c  = db();
$id = $_GET['id'] ?? null;

entete('Mes factures');
echo '<h1>Mes factures</h1>';

if ($id !== null) {
    // ✅ CORRIGÉ (A01 - IDOR) : on exige que la facture appartienne à
    //    l'utilisateur connecté (vérification d'appartenance côté serveur).
    $st = mysqli_prepare($c, "SELECT client, montant, detail FROM factures WHERE id = ? AND client = ?");
    mysqli_stmt_bind_param($st, 'is', $id, $_SESSION['user']);
    mysqli_stmt_execute($st);
    $f = mysqli_fetch_assoc(mysqli_stmt_get_result($st));
    if ($f) {
        echo '<div class="card">';
        echo '<p><strong>Facture #' . (int)$id . '</strong></p>';
        echo '<p>Client : ' . htmlspecialchars($f['client']) . '</p>';
        echo '<p>Détail : ' . htmlspecialchars($f['detail']) . '</p>';
        echo '<p>Montant : ' . htmlspecialchars($f['montant']) . ' MAD</p>';
        echo '</div>';
    } else {
        echo '<p class="err">Facture introuvable ou accès refusé.</p>';
    }
    echo '<p><a href="facture.php">← Retour à mes factures</a></p>';
} else {
    // Liste des factures de l'utilisateur connecté.
    $st = mysqli_prepare($c, "SELECT id, montant, detail FROM factures WHERE client = ?");
    mysqli_stmt_bind_param($st, 's', $_SESSION['user']);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    echo '<table><tr><th>Facture</th><th>Détail</th><th>Montant</th></tr>';
    while ($r = mysqli_fetch_assoc($res)) {
        echo '<tr><td><a href="facture.php?id=' . (int)$r['id'] . '">#' . (int)$r['id'] .
             '</a></td><td>' . htmlspecialchars($r['detail']) . '</td><td>' .
             htmlspecialchars($r['montant']) . ' MAD</td></tr>';
    }
    echo '</table>';
}
pied();
