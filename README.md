# Cockpit DEV — interface OAuth

Site statique dédié au projet DEV. Exécuter `node --test consent.test.mjs` avec Node 20+. La saisie des identifiants est désactivée tant que `auth-config.mjs` ne contient pas la clé **publique** `sb_publishable_` vérifiée pour le projet DEV. Le site ne conserve pas de session dans le stockage navigateur et n’affiche pas les réponses d’erreur brutes.

## Avant publication

1. Confirmer le projet DEV et l'identité OAuth dans Supabase, puis vérifier Site URL, Authorization Path et callback exact du client. Ne publier l’interface et ne modifier Site URL qu’après confirmation que le projet DEV n’a pas d’autre flux dépendant de l’adresse actuelle.
2. Renseigner seulement la clé publiable, activer GitHub Pages sur une source approuvée et vérifier via HTTPS le lien exact qui s’ouvre depuis l’émetteur. Vérifier le formulaire navigateur avec le compte existant. L’écran refuse par défaut une réponse ne permettant pas de relier la demande au client, notamment certains retours de consentement déjà accordé. Qualifier ce cas avant la recette.
3. Vérifier séparément le serveur Edge : signature et rotation ES256, issuer, expiration, audience attendue par le raccordement ChatGPT, subject préautorisé, client OAuth et contrôle en ligne de session/consentement. Échec de ce contrôle = refus. La clé publique du navigateur n’autorise pas des privilèges sur les données. Ne pas élargir le périmètre de la Data API.
4. Tester consentement, refus, token rejeté après révocation et absence de droits pour un autre sujet ou client. La révocation Auth peut invalider les sessions et refresh tokens sans rendre impossible une validation cryptographique d'un JWT déjà émis. Le contrôle de session et de grant du serveur doit être exercé en plus de la signature.

## Future délégation à Codex

Garder le raccordement courant limité à `get_cockpit_status`. Pour une phase séparée, réutiliser les interfaces approuvées de `bridge` et `codex_bridge` après audit de leurs contrats. L'identité et l'espace proviennent du jeton validé. Employer des missions structurées à playbooks fermés, une approbation métier distincte de l'armement local, une clé d’idempotence et une projection expurgée des résultats. Windows récupère les missions par HTTPS sortant. Aucun droit sur une session Desktop existante et aucune commande ou chemin arbitraire depuis le serveur.

## Récupération du mot de passe DEV

Supabase DEV → Authentication → URL Configuration → Redirect URLs : autoriser exactement `https://htboyer.github.io/st-cockpit-auth-dev/recovery.html` sans joker. Conserver la Site URL, l’Authorization Path et le callback OAuth du client ChatGPT. Dans le modèle **Reset Password**, le lien doit utiliser `{{ .ConfirmationURL }}` pour faire vérifier la demande par Supabase et propager la destination. Si le modèle utilise un lien construit manuellement ou une ancienne route, le corriger avant d’envoyer un nouveau lien.

Démarrer depuis la page de récupération publiée. Ouvrir le dernier lien reçu dans le même navigateur et profil. Le navigateur conserve seulement un vérificateur PKCE et une empreinte de l'adresse pendant une durée de validité locale de 15 minutes. Leur présence résiduelle après abandon n'autorise aucun échange au-delà de cette durée. Le code est retiré de l'adresse à l'ouverture. Seul le mot de passe de l’utilisateur existant est mis à jour. Aucun compte n’est créé. La session temporaire est conservée en mémoire et une déconnexion locale est demandée après mise à jour. Ne jamais copier lien, code ou mot de passe dans le chat.

Tests locaux : `node --test consent.test.mjs recovery.test.mjs`.
