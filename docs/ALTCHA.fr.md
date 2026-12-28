# ALTCHA en option

ALTCHA ajoute une case à cocher pour certaines visites. Le serveur vérifie la preuve de travail. Cette vérification ne permet pas de confirmer l’identité du visiteur.

## Tester le serveur en local

Dans le dossier du dépôt extrait, avec Node.js 22.23 ou 24 et npm, lancez les commandes suivantes.

```sh
npm ci
npm run demo:altcha
```

Le résultat **3/3** indique que la vérification a réussi et que le cookie ouvre la page de test. L’erreur **403** de la deuxième étape est attendue. La même instance a refusé la seconde utilisation de la preuve. Les clés de test restent en mémoire.

## Installer sur un nouveau site

Installez d’abord [l’archive Shield](../README.fr.md#choisir-une-installation), puis ajoutez ces deux paquets dans le dossier du site.

```sh
npm install altcha-lib@^2.8.0 altcha@^3.5.0
```

### Node.js / Fetch

Remplacez la commande de copie standard par `npx privacynex-shield assets --altcha --public public`. Reprenez la configuration IP de confiance de l’exemple Fetch et utilisez deux secrets serveur distincts.

```js
import { createShieldHandler } from 'privacynex-shield/fetch';
import * as altcha from 'privacynex-shield/altcha';

const handle = createShieldHandler(app, {
  SHIELD_SECRET: process.env.SHIELD_SECRET,
  ALTCHA_HMAC_KEY: process.env.ALTCHA_HMAC_KEY,
  SHIELD_CLIENT_IP_HEADER: 'X-Real-IP',
}, altcha);
```

### Cloudflare Pages Functions

Lancez l’initialisation une seule fois dans le dossier du site. Si vous avez déjà installé le mode automatique, suivez les indications de migration ci-dessous.

```sh
npx privacynex-shield init --altcha --functions functions --public public
```

Créez deux secrets distincts côté serveur, `SHIELD_SECRET` et `ALTCHA_HMAC_KEY`. Utilisez des clés différentes pour chaque environnement. Une configuration incomplète peut entraîner une réponse HTTP 503.

L’initialiseur refuse de remplacer les fichiers existants. Pour ajouter ALTCHA à un site déjà équipé de Shield, intégrez les trois fichiers de `server/altcha/` à vos fonctions. Servez le module `altcha/i18n` sous `/pnx-shield/altcha.js` avec sa licence MIT.

## Durée et limites

L’autorisation de demander un défi expire au bout de cinq minutes. Le défi lui-même reste valable deux minutes. Si la vérification expire, sélectionnez **Réessayer**.

Shield mémorise les preuves utilisées et les compteurs dans chaque instance. Ces contrôles ne sont pas partagés entre les instances et disparaissent au redémarrage.

Le [guide technique anglais](ALTCHA.md) détaille les exports, chemins, CSP et
limites. [Captures et aperçu visuel](ALTCHA.md#preview) : l’aperçu ne délivre aucun
accès et les marques restent régies par `TRADEMARKS.md`.
