<?php
// Point d'entrée unique : on arrive sur la page de connexion.
require 'inc.php';
header('Location: ' . (est_connecte() ? 'accueil.php' : 'login.php'));
exit;
