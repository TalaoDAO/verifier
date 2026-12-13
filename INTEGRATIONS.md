# Intégrer la vérification d’âge à un agent IA

## Identity support — 0.2.0 alpha

See [identity setup, explicit attributes and portrait](CONNECTOR_GUIDE.md#identity-support--020-alpha-13-december-2026). Native and remote 0.2.0 add a separate identity instance; the age-specific instructions below remain applicable to age instances only. Do not describe the old published age endpoint as supporting identity before deployment.


Guide du connecteur 0.2.0. Quotas actualisés le 2 décembre 2026 ;
les recettes éditeurs conservent leur vérification du 29 octobre 2026.
Les exemples ci-dessous sont des configurations à adapter, **pas une affirmation
qu’un test réel dans chacune de ces applications a déjà été effectué**.

## Préparer le connecteur une seule fois

Suivre le [README](README.md) : créer un client **MCP / vérification d’âge** sur
le [formulaire du bridge](https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=fr),
vérifier son email développeur et télécharger le JSON. Utiliser ce JSON tel quel
en `0600` hors Git, avec un venv dédié. Callback par défaut :
`http://127.0.0.1:5088/callback`. Aucune clé API ni secret client à obtenir.

Dans les exemples, remplacer :

- `/ABS/eudi-age/.venv/bin/python` par l’interpréteur du connecteur ;
- `/ABS/eudi-age/server.py` par le lanceur ;
- `/PRIVATE/eudi-age.json` par le JSON privé.

Aucune clé n’apparaît dans ces commandes. L’hôte MCP lance le serveur lui-même :
ne pas lancer simultanément un second exemplaire sur le même port. Une instance
locale est destinée à un seul utilisateur/hôte ; ne pas partager les handles.

## Codex : CLI, IDE et application locale

Ajouter le serveur stdio :

```bash
codex mcp add eudi-age -- /ABS/eudi-age/.venv/bin/python /ABS/eudi-age/server.py --config /PRIVATE/eudi-age.json
codex mcp list
```

Ou ajouter **une seule fois** dans la configuration MCP existante, sans l’écraser :

```toml
[mcp_servers.eudi-age]
command = "/ABS/eudi-age/.venv/bin/python"
args = ["/ABS/eudi-age/server.py", "--config", "/PRIVATE/eudi-age.json"]
```

La configuration Codex se trouve normalement dans `~/.codex/config.toml`.
Dans les interfaces locales proposant **MCP servers**, choisir STDIO et les mêmes
commande/arguments, puis redémarrer la connexion. Vérifier les deux outils.
Une exécution cloud n’a pas nécessairement accès au processus ni au navigateur
local ; ne pas supposer que cette recette y fonctionne.

[Documentation officielle Codex MCP](https://developers.openai.com/codex/mcp/).

## Claude Code

```bash
claude mcp add --transport stdio eudi-age -- /ABS/eudi-age/.venv/bin/python /ABS/eudi-age/server.py --config /PRIVATE/eudi-age.json
claude mcp list
```

Utiliser `/mcp` pour contrôler la connexion. Garder les demandes d’approbation
pour `start_age_verification` ; ne pas donner un accord permanent à des créations
inattendues. Le modèle n’a pas besoin de connaître la configuration OIDC.

[Documentation officielle Claude Code MCP](https://code.claude.com/docs/en/mcp).

## Claude Desktop

Un bundle MCPB de préparation est disponible ; suivre [PUBLICATION.md](PUBLICATION.md)
pour son installation macOS et les vérifications restantes avant soumission.
La configuration manuelle ci-dessous reste disponible.

Dans les réglages développeur, ouvrir la configuration MCP et **fusionner**
cette entrée avec les serveurs existants :

```json
{
  "mcpServers": {
    "eudi-age": {
      "command": "/ABS/eudi-age/.venv/bin/python",
      "args": ["/ABS/eudi-age/server.py", "--config", "/PRIVATE/eudi-age.json"]
    }
  }
}
```

Sur Windows, utiliser le chemin réel de `Scripts/python.exe` et des chemins JSON
échappés (`C:\\...`). Redémarrer Claude Desktop, vérifier les outils, puis lancer
une demande de test. Ne pas confondre un serveur local Desktop et un connecteur
distant configuré dans Claude web.

[Guide MCP Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers).

## VS Code / GitHub Copilot

Configuration locale `.vscode/mcp.json` :

```json
{
  "servers": {
    "eudi-age": {
      "type": "stdio",
      "command": "/ABS/eudi-age/.venv/bin/python",
      "args": ["/ABS/eudi-age/server.py", "--config", "/PRIVATE/eudi-age.json"]
    }
  }
}
```

Activer le serveur dans les outils du mode agent. Ne pas committer des chemins
privés ou secrets dans une configuration de projet partagée.
[Documentation VS Code MCP](https://code.visualstudio.com/docs/copilot/customization/mcp-servers).

## Cursor et autres clients stdio

Les clients utilisant `mcpServers` peuvent reprendre le JSON Claude Desktop ;
Cursor utilise notamment `.cursor/mcp.json`. Vérifier les chemins, le catalogue
d’outils et la prise en charge du transport dans la version installée.
[Documentation Cursor MCP](https://cursor.com/docs/context/mcp).

## ChatGPT / GPT : distinguer le modèle et son application

GPT est un modèle ; c’est l’application qui décide comment appeler les outils.
Le pilote peut être utilisé par une application d’agent qui prend en charge MCP
stdio sur le même ordinateur, mais **aucun connecteur ChatGPT public n’est livré**. OpenAI documente aussi
une voie de publication Desktop pour les serveurs locaux ; voir
[le plan de distribution GPT](PUBLICATION.md#gpt-agents-three-distinct-execution-targets).

La documentation OpenAI décrit des serveurs MCP distants et des connexions via
Secure MCP Tunnel. Pour un serveur public : HTTPS, Streamable HTTP et contrôle
d’accès adapté sont nécessaires. Un tunnel privé peut être étudié pour un test,
selon l’offre et les politiques du compte ; il n’est pas configuré par ce projet.
Il faut aussi que le lien navigateur aboutisse sur l’ordinateur de l’utilisateur.
Ne pas renseigner l’URL du compagnon `http://127.0.0.1:5088` comme URL MCP : cette
page ne parle pas MCP HTTP.

- [Connecter et tester dans ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt)
- [MCP dans l’API OpenAI](https://developers.openai.com/api/docs/guides/tools-connectors-mcp)

Aucune clé OpenAI ni Anthropic n’est nécessaire dans ce connecteur : ces
applications gèrent elles-mêmes leur accès au modèle.

## Test manuel commun

1. Vérifier l’apparition de `start_age_verification` et `get_verification_status`.
2. Demander : « Je souhaite tester ma majorité avec mon EUDI Wallet. Crée la
   demande et affiche le lien privé. » Autoriser cet appel.
3. Ouvrir le lien **sur le même ordinateur que le processus MCP**. Ne pas le
   partager. Cliquer sur le bouton de vérification : le bridge HTTPS affiche le QR
   ou le bouton d’ouverture du wallet. Scanner le QR depuis le téléphone ;
   le loopback du téléphone n’est pas celui de l’ordinateur.
4. Vérifier la demande dans le wallet et autoriser la présentation.
5. Demander à l’agent de consulter le statut, au plus toutes les trois secondes.
   Seul `verified` avec `age_over_18: true` confirme le résultat.
6. Tester aussi expiration, refus et handle inconnu : aucun résultat positif.

Le résultat ne prouve ni l’identité de l’utilisateur ni l’autorisation d’une
opération métier ultérieure. Ne jamais faire confiance à une simple phrase
« je suis majeur » ou à une capture d’écran transmise au modèle.

## LLM local et ChatGPT web

Un LLM local utilise le connecteur stdio si son application hôte prend en charge
MCP et les appels d'outils. Configurer la même commande Python / `server.py`
avec `--config` ; ouvrir les liens sur l'ordinateur du connecteur. Le modèle
peut rester local, mais le bridge et le Wallet nécessitent Internet. Sans support
MCP dans l'application hôte, prévoir un adaptateur client MCP ; le modèle seul
ne lance pas le connecteur. Ne pas confondre le loopback d'un conteneur et celui
du navigateur utilisateur.

Pour ChatGPT web, l'implémentation distante alpha et la configuration AWS/Keycloak
sont décrites dans **REMOTE.md**, livré dans le ZIP serveur distant. Le bundle
Claude Desktop reste distinct. Aucun déploiement ni test ChatGPT/Wallet réel
n'est établi par les tests automatisés.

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

## Abonnement Pro et multiplicateur

Le même Client ID et le même JSON servent en Free et en Pro. Après confirmation
du paiement réel, le bridge applique 3 900 × N tentatives/mois civil UTC et
300 × N/jour, pour 39 € HT × N/mois (N entier de 1 à 100). Par exemple,
Pro ×3 : 11 700/mois, 900/jour, 117 € HT/mois. Le choix du forfait lors de
l'inscription ne l'active pas ; Stripe test n'ouvre pas de droit payant.
Gérer l'application éligible dans [Mon compte](https://wallet-connectors.com/access/).
Le connecteur conserve ses protections de 3 demandes actives et 10 démarrages/minute,
même en Pro ; aucun budget n'est augmenté par un argument d'outil ou une édition
locale du JSON. Voir le README pour le prorata, les quotas partagés et les limites
bridge non multipliées. Le serveur distant utilise un client web dédié : son
abonnement n'est pas un abonnement individuel pour chaque utilisateur ChatGPT.
