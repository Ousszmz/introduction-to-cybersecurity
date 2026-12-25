<?php
require 'inc.php';
exiger_connexion();
$msg = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['photo'])) {
    // ✅ CORRIGÉ (A08) : on vérifie le TYPE RÉEL (getimagesize) et on génère un
    //    NOM ALÉATOIRE avec une extension sûre. Un shell.php est rejeté car ce
    //    n'est pas une image ; combiné à l'étape 4, aucun script ne s'exécute.
    $autorisees = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/gif' => 'gif'];
    $info = @getimagesize($_FILES['photo']['tmp_name']);
    $mime = $info['mime'] ?? '';
    if (!isset($autorisees[$mime])) {
        $msg = '<span class="err">Fichier refusé : seules les images JPG, PNG ou GIF sont acceptées.</span>';
    } else {
        $nom  = bin2hex(random_bytes(8)) . '.' . $autorisees[$mime];
        if (move_uploaded_file($_FILES['photo']['tmp_name'], __DIR__ . '/uploads/' . $nom)) {
            $msg = 'Photo enregistrée : <a href="uploads/' . htmlspecialchars($nom) . '">uploads/' .
                   htmlspecialchars($nom) . '</a>';
        } else {
            $msg = '<span class="err">Échec du téléversement.</span>';
        }
    }
}

entete('Mon profil');
?>
<h1>Mon profil</h1>
<p>Téléversez votre photo de profil.</p>
<form method="post" enctype="multipart/form-data" class="card">
  <p><input type="file" name="photo"></p>
  <button type="submit">Envoyer</button>
</form>
<?php if ($msg): ?><div class="card"><?= $msg ?></div><?php endif; ?>
<?php pied(); ?>
