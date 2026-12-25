FROM php:8.2-apache

# mysqli pour la connexion à MySQL ; ping + openssh pour l'injection de
# commande et la cible SSH ; python non requis ici.
RUN apt-get update && apt-get install -y --no-install-recommends \
        iputils-ping \
        openssh-server \
    && docker-php-ext-install mysqli \
    && rm -rf /var/lib/apt/lists/*

# Config PHP volontairement permissive pour le lab :
# - affichage des erreurs SQL (facilite l'UNION et le debug en cours)
# - cookie de session LISIBLE en JavaScript (HttpOnly OFF) -> vol par XSS possible
RUN { \
      echo 'display_errors = On'; \
      echo 'error_reporting = E_ALL'; \
      echo 'session.cookie_httponly = 0'; \
      echo 'session.cookie_samesite ='; \
    } > /usr/local/etc/php/conf.d/lab.ini

# L'appli vulnérable. La version corrigée sera déposée depuis app-fix/.
COPY app/ /var/www/html/
# Dossier d'upload inscriptible par le serveur (et capable d'exécuter du PHP :
# c'est volontaire pour A08).
RUN chmod -R 0777 /var/www/html/uploads

# Active volontairement le listing de /uploads (démo A05) : Apache récent le
# désactive par défaut.
COPY vuln-uploads.conf /etc/apache2/conf-enabled/vuln-uploads.conf
RUN a2enmod autoindex headers

# Préparation SSH
RUN mkdir -p /run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/'          /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 22
ENTRYPOINT ["/entrypoint.sh"]
