FROM php:8.2-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip \
    && pip3 install --break-system-packages paramiko requests \
    && rm -rf /var/lib/apt/lists/*

# Page de collecte des cookies volés + journal lisible.
COPY collect.php /var/www/html/collect.php
COPY cookies.php /var/www/html/cookies.php
RUN touch /var/www/html/cookies.log && chown www-data:www-data /var/www/html/cookies.log

# Scripts de brute force (hors racine web).
# dictionnaire.txt = mots de passe à ESSAYER (à ne pas confondre avec le
# /etc/passwd de la cible, qui contient les UTILISATEURS).
COPY brute_ssh.py brute_login.py dictionnaire.txt /scripts/
