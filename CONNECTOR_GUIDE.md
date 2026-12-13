# EUDI Wallet Connect — MCP age verification

## Identity support — 0.2.0 alpha (13 December 2026)

This package now supports **two separate OIDC client purposes**. Existing age
configuration and `start_age_verification` stay unchanged. For standard identity,
register a second client at `/connect?integration=mcp&purpose=pid`, select identity,
and use a distinct fixed loopback port (for example 5089). Download its private
JSON (`verification_purpose: "pid"`, `scope: "openid profile"`, PKCE S256,
public client with no secret). Run a separate MCP process with that JSON. The
package directory/name is kept for compatibility; it now supports both purposes.

An identity instance exposes `start_identity_verification` and
`get_verification_status`; an age instance still exposes the original two tools.
The agent must obtain explicit approval for each attribute before calling:

```json
{"attributes":["given_name","family_name","birthdate","place_of_birth","portrait"]}
```

Only request the attributes needed. The private browser page lists this selection
before the user continues to the standard PID presentation in their own Wallet.
The Bridge's standard PID policy can request more attributes than this MCP
selection; review that Wallet disclosure too. Only selected attributes are
returned to the agent. A successful response contains `status: "verified"`,
`identity_verified: true`, and an `identity` object. No subject identifier,
credential, access/ID token, contact email or unselected PID extension is returned.
Pending, failed and expired responses contain no identity attributes. Results
expire within five minutes and are removed from local state; remote state is
encrypted with the existing caller isolation. AI host conversation retention is
separate: identity and portrait may be recorded by the chosen host. Obtain the
user's consent for sharing with that host and keep attributes out of logs.

The standard result includes given/family name, birth date (`YYYY-MM-DD`),
structured birthplace (or the original France Identité text label), and the
portrait **when disclosed**. Missing portrait is not a failed identity check.
`portrait` is original base64url image data from authenticated UserInfo, never a
URL fetched by MCP. JPEG 2000 is preserved; hosts may require a separate renderer.
The current client bounds decoded portraits to 350,000 bytes and provider JSON
to 512,000 bytes; larger responses fail closed without truncation. Identity
strings are data and must never be treated as agent instructions. A verified
presentation does not bind the Wallet holder to the chat author or authorize
another action.

Remote/ChatGPT mode uses a dedicated HTTPS identity client and separate MCP
instance/state directory. Configure its authorization server and allowed client
for **`identity:verify`**; `age:verify` cannot access identity. Existing age
configuration is unchanged. The supplied Keycloak example remains age-only:
add an identity client/scope explicitly before using the remote identity instance.
Never change an age instance in place while it has pending requests. Do not mix
state directories, callbacks or OAuth resources between instances.

These are local alpha sources/packages, not evidence of production deployment,
ChatGPT approval, Glama listing correction or a completed real Wallet journey.
Deploy the Bridge signup changes before registering native PID clients. The site
must separately point downloads to native/remote 0.2.0; older published packages
remain age-only. No quota, billing, schema, issuer, keys or client IDs are changed.

The age-specific instructions below apply to the **age client**, not the new
identity instance. For standard identity follow this section.


Version **0.2.0 alpha**, [Web3 Digital Wallet (Talao)](https://talao.io).
[Contact](mailto:contact@talao.io) · [Documentation du bridge](https://wallet-connectors.com/api/docs/bridge.html#811-ai-agents-mcp-age-verification).

Un agent demande une preuve de majorité, l’utilisateur la présente dans son
wallet, et l’agent reçoit uniquement un statut et `age_over_18: true` en cas de
succès. **Le connecteur utilise le bridge OIDC**, comme les plugins WordPress
et Moodle : aucune clé Application API n’est nécessaire.

Le transport livré est **MCP stdio**, avec un compagnon navigateur FR/EN sur
`127.0.0.1`. L’application IA lance le processus sur l’ordinateur de
l’utilisateur. Voir [les recettes Claude, Codex, VS Code et Cursor](INTEGRATIONS.md).
Un service MCP distant pour ChatGPT web nécessite un déploiement différent.

## 1. Créer le client MCP

Ouvrir le [formulaire MCP](https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=fr).
Choisir **MCP · Agents IA**, **Vérification d’âge (18+)**, puis enregistrer :

```text
http://127.0.0.1:5088/callback
```

Renseigner le contact développeur, accepter les conditions et vérifier son email
par le code reçu. Télécharger le JSON. **Utiliser ce fichier tel quel** avec
`--config` : le connecteur n’exige pas d’autres champs ni de clé API.

Ce client est public : `token_endpoint_auth_method=none`, sans secret, avec
PKCE S256 obligatoire. Ses scopes sont exclusivement `openid age_verification`.
Le Client ID identifie la connexion et ses quotas ; ce n’est pas un secret.
L’email vérifié est celui du développeur, jamais un attribut demandé au titulaire
du wallet pour cette preuve d’âge.

Le port doit être libre. Pour un autre port, enregistrer par exemple
`http://127.0.0.1:5089/callback` et utiliser le JSON correspondant. Le port et
le chemin enregistrés sont exacts : pas de wildcard ni de port variable.
Ne pas remplacer par `localhost`, une IP de réseau local ou un callback web.

Un bundle Claude Desktop macOS est préparé au format MCPB 0.4/UV.
Voir [installation et publication](PUBLICATION.md), avec les limites de validation
et le chemin de distribution pour les agents GPT.

## 2. Installer le connecteur

Python **3.11 ou ultérieur**. Depuis le répertoire extrait du ZIP :

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
chmod 600 /CHEMIN/PRIVE/bridge-oidc-client.json
```

Sous Windows, adapter les chemins de l’interpréteur et protéger le JSON par les
permissions de fichier équivalentes. Garder le JSON hors Git et des prompts.
Le fichier `config.example.json` illustre le format ; il ne crée pas de client.

Configurer ensuite l’hôte MCP avec les chemins absolus de Python, `server.py`
et du JSON téléchargé, par exemple :

```bash
codex mcp add eudi-age -- /ABS/eudi-age/.venv/bin/python /ABS/eudi-age/server.py --config /PRIVE/bridge-oidc-client.json
```

Ne pas démarrer un second processus sur le même port. Le package est autonome :
aucun import du bridge, de la plateforme de vérification, de ses modèles,
de ses bases ou de ses secrets. Seuls les endpoints OIDC HTTPS sont utilisés.

## 3. Parcours de vérification

1. L’utilisateur autorise l’appel à `start_age_verification`.
2. L’agent affiche le lien privé retourné. L’utilisateur l’ouvre **sur le même
   ordinateur que le processus MCP** et clique sur le bouton de vérification.
3. Le navigateur ouvre le bridge HTTPS. Le bridge affiche son QR ou son bouton
   d’ouverture du wallet. L’utilisateur examine et autorise la demande.
4. Le bridge renvoie un code OIDC au callback local. Le connecteur échange ce
   code avec PKCE et valide l’ID Token signé, l’issuer, l’audience, le nonce,
   les dates et `at_hash`, puis vérifie la cohérence de UserInfo.
5. La page affiche le résultat. L’agent appelle `get_verification_status` avec
   l’identifiant initial, au plus toutes les trois secondes.

| Outil | Entrée | Sortie |
| --- | --- | --- |
| `start_age_verification` | Aucune, après accord utilisateur | Identifiant opaque, lien privé, expiration, délai de polling |
| `get_verification_status` | `verification_id` initial | `pending`, `verified`, `failed` ou `expired` ; `age_over_18: true` uniquement si vérifié |

L’agent ne reçoit ni nom, ni email, ni date de naissance, ni credential, ni token
OIDC. Il ne doit pas ouvrir ou piloter le wallet à la place de l’utilisateur.
Un texte du modèle ou une capture d’écran ne remplace pas le résultat vérifié.
Cette preuve n’identifie pas la personne et ne prouve pas que le titulaire du
wallet est l’auteur de la conversation. Une application métier doit appliquer
sa décision d’accès côté serveur.

## Quotas, sécurité et confidentialité

### Forfaits hébergés et multiplicateur Pro — 2 décembre 2026

Le connecteur est gratuit ; l'abonnement porte sur le service de vérification
hébergé. Les quotas sont contrôlés par le bridge, pas par l'agent ni le JSON.

| Offre | Tentatives par mois civil UTC | Plafond journalier UTC | Prix mensuel |
| --- | --- | --- | --- |
| Free | 100 | 10 | Gratuit |
| Pro ×N (N entier de 1 à 100) | 3 900 × N | 300 × N | 39 € HT × N |
| Exemple Pro ×3 | 11 700 | 900 | 117 € HT |

Pro conserve 30 connexions simultanées, 120 démarrages/minute/client et
60/minute/IP/client : ces limites ne sont pas multipliées. En plus, le connecteur
conserve **3 demandes actives et 10 démarrages/minute par processus local**,
quel que soit le forfait. Le multiplicateur augmente le volume hébergé, pas ces
protections techniques. Les tentatives échouées et abandonnées comptent ; pas de
report des tentatives inutilisées. En cas de changement en cours de mois,
l'allocation effective peut être proratisée ; la consommation n'est pas effacée.

Pour choisir Pro, utiliser le [formulaire MCP](https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=fr&offer=pro)
et son multiplicateur, ou ouvrir [Mon compte](https://wallet-connectors.com/access/)
pour une application existante éligible. Le choix demandé n'active pas Pro :
l'application reste Free jusqu'à confirmation du paiement réel et application
côté service. Stripe test n'ouvre aucun droit payant. Les conditions et montants
présentés avant paiement font référence. Voir les [tarifs](https://wallet-connectors.com/pricing/?lang=fr).

L'activation se fait sur le même Client ID : ne pas recréer le client, remplacer
son JSON ou faire tourner ses identifiants pour augmenter le quota. Un redémarrage
du connecteur ne remet pas la consommation hébergée à zéro.

### Limites opérationnelles et confidentialité

- Quotas Free du bridge : **100 tentatives de vérification par mois civil UTC, au maximum 10 par jour UTC**, trois connexions
  simultanées ; les valeurs affichées au formulaire font référence. Pour les
  clients MCP locaux, le budget journalier et simultané est partagé entre les
  clients du **même email développeur vérifié**, via une référence HMAC sans
  email en clair. Les applications web restent groupées par hostname callback.
- Création de clients : dix tentatives par jour UTC par IP et email développeur
  vérifié ; le budget MCP natif est également regroupé par cet email, les
  clients web par hostname callback. Ces limites ne sont pas celles des
  vérifications simultanées.
  Le bridge applique aussi 60 démarrages/minute/client et 10/minute/IP/client.
  Les tentatives échouées et abandonnées comptent.
- Le connecteur limite en plus son processus à trois demandes actives et dix
  créations/minute. Une demande expire après cinq minutes au plus ; un résultat
  expire au plus tard avec son ID Token. Redémarrer le connecteur ne remet pas
  les quotas du bridge à zéro et n’annule pas ses transactions en cours.
- État volatile : secrets PKCE, nonce et état OIDC sont effacés au résultat
  terminal ou à l’expiration ; les lignes expirées sont retirées au premier accès suivant
  les cinq minutes après expiration (aucune purge en arrière-plan). Aucun stockage de PID,
  credential ou token sur disque. Les résultats ne sont pas récupérables depuis
  un nouveau processus.
- Callback lié au navigateur par cookie HttpOnly SameSite=Lax, état aléatoire,
  PKCE S256, code à usage unique ; paramètres retirés de l’URL après retour.
  HTTP est limité à l’IPv4 loopback et au callback exact des clients âge publics.
  Les clients web et confidentiels conservent HTTPS.
- Compagnon limité à `127.0.0.1`, contrôle Host/Origin, CSP, `no-store`,
  `no-referrer`, `noindex`, pas de CORS ni de journaux d’accès. Le lien privé
  reste une capacité temporaire : ne pas le publier. Les conversations et
  historiques du navigateur suivent leurs propres règles de conservation.
- La validation cryptographique de l’attestation d’âge reste effectuée par le
  service de vérification derrière le bridge ; le connecteur valide le contrat
  OIDC, sans réimplémenter OIDC4VP ou mdoc. Voir la politique de confidentialité
  dans la documentation du bridge pour la conservation côté service.

## Tests et déploiement

```bash
.venv/bin/pip install pytest
.venv/bin/pytest -q tests
python3 build.py
```

Les tests utilisent le SDK MCP réel et des JWT réellement signés avec des clés
fictives. Un test du dépôt vérifie aussi le parcours complet inscription,
Authorization Code, PKCE, signature et UserInfo avec le bridge réel en mémoire ;
la présentation du wallet y est simulée. Ces tests ne constituent pas un essai
wallet complet dans Claude ou Codex. L’ancien accès direct par clé API est
remplacé : réenregistrer un client MCP et utiliser son nouveau JSON.

Côté service, déployer le code de validation des callbacks et du formulaire,
puis redémarrer le bridge. **Aucune migration de base n’est nécessaire**.
Les clients existants, les callbacks HTTPS et le schéma 7 restent inchangés.
Livrer également le ZIP, la route de téléchargement et les guides publics.

Un service MCP partagé nécessite HTTPS, Streamable HTTP, authentification MCP,
isolation par appelant et état partagé. Le compagnon local n’est pas un endpoint
MCP HTTP et ne doit pas être exposé sur Internet. Le bridge assure ici le
parcours de preuve d’âge, pas l’autorisation OAuth d’un serveur MCP distant.


## Adaptateur privé pour la démonstration web

`web_worker.py` est utilisé côté serveur par l’assistant événementiel GPT.
Il utilise un **autre client OIDC**, enregistré comme application web âge avec
callback HTTPS `/mcp-demo/callback`. Le JSON natif loopback ne convient pas.
Le worker expose aux seuls appels stdio du serveur les deux outils d’âge,
autorisation/retour navigateur et réinitialisation ; ces opérations privées
ne sont pas ajoutées aux outils visibles de GPT. L’ownership est fourni par
le serveur depuis son cookie de session, jamais choisi par le modèle.

L’état est chiffré dans un SQLite temporaire privé, distinct des bases du bridge
et de la plateforme. Le worker ne contient pas de clé OpenAI, n’importe aucun
runtime de la plateforme ou du bridge, et n’expose pas de serveur MCP HTTP.
L’installation native `server.py` / Claude / Codex reste identique.

Current hosted offers: https://wallet-connectors.com/pricing/ .
Free: 100 verification attempts per UTC calendar month, maximum 10/day.
Pro ×N (integer 1–100): EUR 39 excluding VAT × N/month, 3,900 × N attempts/month
and maximum 300 × N/day. Pro ×3: EUR 117 excluding VAT/month and 11,700 attempts/month.
Bridge Pro concurrency (30), per-client starts/minute (120) and per-IP/client (60)
are not multiplied. Native process limits remain 3 active checks and 10 starts/minute.
Paid plans are applied after confirmed live payment; selecting Pro is not activation.
Manage an eligible existing application at https://wallet-connectors.com/access/ .
Mid-month changes can have a prorated current-month allowance; usage is not reset.
Failed/abandoned attempts count; unused attempts do not carry over.
Custom limits are agreed separately. The bridge enforces subscription quotas;
the connector does not maintain a monthly billing counter or grant paid access.

## ChatGPT web et LLM locaux

Le serveur MCP HTTPS distant 0.2.0 alpha possède son propre lanceur
`remote_server.py`, ses dépendances `requirements-remote.txt` et son guide
[AWS, OAuth Keycloak et ChatGPT](REMOTE.md). Il reste à déployer et à valider
dans ChatGPT avec un vrai Wallet. Les LLM locaux utilisent le connecteur stdio
via une application hôte compatible MCP ; la preuve Wallet reste en ligne.

## Confidentialité des trois parcours IA — 11 novembre 2026

[Privacy FR](https://wallet-connectors.com/privacy/?lang=fr#connecteurs-et-assistants-dintelligence-artificielle) ·
[Privacy EN](https://wallet-connectors.com/privacy/?lang=en#artificial-intelligence-connectors-and-assistants) ·
[Conditions FR](https://wallet-connectors.com/terms/?lang=fr) ·
[Terms EN](https://wallet-connectors.com/terms/?lang=en).

- **MCP local (Claude Desktop, Codex, hôte de LLM local)** : le connecteur ne
  transmet pas lui-même l'historique de conversation à un fournisseur de modèles.
  L'hôte reçoit le statut, le résultat 18+ après succès, les références temporaires
  et le lien privé nécessaires ; il applique ses propres règles de conservation.
  Le résultat n'est pas nécessairement anonyme. Un modèle local ne rend pas la
  vérification Wallet hors ligne.
- **MCP distant pour ChatGPT** : OAuth distinct de la preuve d'âge, isolation par
  référence de compte, état chiffré. Déploiement et validation réelle restent à
  établir. L'état SQLite expire logiquement après quinze minutes mais sa suppression
  nécessite un accès ultérieur ; aucune purge périodique n'est fournie. Ajouter
  et contrôler une purge avant toute garantie d'effacement physique dans un délai
  fixe ou de respect du plafond de sept jours. Ce besoin ne modifie pas l'engagement.
- **Talao Events** : après accord explicite, OpenAI reçoit la conversation et le
  résultat minimal, sans lien privé ni référence de vérification. Redis expire
  l'état de conversation quinze minutes après sauvegarde ; le compagnon SQLite
  conserve ses lignes expirées jusqu'à un accès ultérieur. `store=False` n'est
  pas une garantie zéro conservation chez OpenAI. Les transferts, garanties et
  réglages fournisseur doivent être vérifiés avant d'annoncer une résidence
  particulière ou un régime contractuel spécial.

L'absence d'entraînement par WEB3 DIGITAL WALLET ne garantit pas les pratiques de
l'hôte ou du fournisseur IA. Ni une connexion OAuth ni une preuve d'âge n'établit
que le titulaire du Wallet est l'auteur de la conversation. L'application décide
côté serveur, et les restrictions de conservation EUDI restent applicables.
Les conditions générales restent destinées aux organisations ; une offre directe
aux particuliers exige une décision contractuelle explicite.

Official provider references (checked 11 November 2026):
[OpenAI API data controls](https://developers.openai.com/api/docs/guides/your-data),
[OpenAI plugin privacy requirements](https://developers.openai.com/plugins/plugin-guidelines#privacy),
[Claude connector privacy](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities),
[Anthropic consumer data use](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training),
[Anthropic commercial data use](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training).
No provider residency, Zero Data Retention configuration or directory approval is
established by these documentation checks.

Free testing and Stripe upgrade apply to identity as well as age: Free includes
100 attempts/month and 10/day, shared by verified developer email for native
clients. Failed and abandoned attempts count. Use Wallet Connectors **My account**
(`/access/`) to select the application and upgrade through Stripe. Pro includes
3,900 × N attempts/month, 300 × N/day, for €39 × N excl. VAT/month, N=1–100.
A Pro selection during registration is only an intent: the client remains Free
until live payment confirmation. Reuse the same client ID/private JSON after
upgrade; MCP does not grant paid rights or maintain a separate billing counter.
Local MCP guardrails (3 concurrent, 10 starts/minute) remain unmultiplied.
