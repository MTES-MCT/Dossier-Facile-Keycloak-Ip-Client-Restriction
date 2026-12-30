# Keycloak Client IP WhitelistExecutor

Ce projet implémente un ClientPolicyExecutor personnalisé pour Keycloak qui permet de restreindre l'authentification des clients à des plages d'adresses IP spécifiques (blocs CIDR).

## Fonctionnalités

- **Validation d'adresses IP** : Vérifie que l'adresse IP du client est dans les plages autorisées
- **Support des blocs CIDR** : Prend en charge la notation CIDR (ex: 192.168.1.0/24)
- **Support des proxies** : Lit l'en-tête X-Forwarded-For par la fin et gère un proxy de confiance
- **Configuration flexible** : Les plages IP sont configurées via les attributs du client
- **Logging détaillé** : Fournit des logs pour le débogage et la surveillance

## Configuration

### Attribut du client

Le ClientPolicyExecutor utilise l'attribut `allowed.ip.ranges` du client pour définir les plages IP autorisées.

**Format** : Liste de blocs CIDR séparés par des virgules
**Exemple** : `192.168.1.0/24,10.0.0.0/8,203.0.113.0/24`

### Configuration dans Keycloak

1. **Déployer le ClientPolicyExecutor** :
   ```bash
   ./deploy-client-ip-restriction.sh
   ```

2. **Configurer le ClientPolicyExecutor** :
   - Se rendre dans "Realm settings"
   - Aller dans l'onglet Client policies
   - Créer un nouveau "client profile" (bouton "Create client profile")
   - Renseigner le nom (ex: "IP Restriction Profile")
   - Dans "Executors" il faut ajouter "df-ip-whitelist-client"
   - Ensuite il faut créer une "Client policy" onglet Policies (bouton "Create client policy")
   - Renseigner le nom (ex: "IP Restriction Policy")
   - Pour savoir sur qu'elle client appliquer la politique, dans la partie "Conditions" ajouter une condition
   - Choisir "Client attribute" dans le menu déroulant
   - Renseigner comme clé : "has.ip.restriction" et comme valeur "true"

3. **Ajouter l'attribut au client** :
    - Utiliser le script `add-client-attribute.sh` pour ajouter l'attribut `allowed.ip.ranges` au client
    - Utiliser le même script pour ajouter l'attribut `has.ip.restriction` avec la valeur `true` au client

```bash
     ./add-client-attribute.sh "client-id" "realm" allowed.ip.ranges '10.0.0.0/8' "user" "password" "keycloak auth url"
     ./add-client-attribute.sh "client-id" "realm" has.ip.restriction true "user" "password" "keycloak auth url"
```

## Exemples de configuration

### Plages IP privées
```
192.168.0.0/16,10.0.0.0/8,172.16.0.0/12
```

### Plages IP spécifiques
```
203.0.113.0/24,198.51.100.0/24
```

### IP unique
```
192.168.1.100/32
```

## Comportement

- **Client hors policy** : Si le client ne remplit pas la condition de la policy (`has.ip.restriction` à `true`), l'extension n'est pas appelée et ne filtre rien
- **Plages absentes** : Si la policy s'applique au client mais que `allowed.ip.ranges` est absent ou vide, l'accès est refusé. Il faut donc renseigner `allowed.ip.ranges` avant `has.ip.restriction`
- **Avec restriction** : Seules les adresses IP dans les plages configurées sont autorisées
- **Erreur d'IP** : Si l'adresse IP ne peut pas être déterminée, l'accès est refusé
- **IP non autorisée** : Si l'adresse IP n'est pas dans les plages autorisées, l'accès est refusé

## Détection de l'adresse IP

Chaque proxy ajoute à la fin de l'en-tête `X-Forwarded-For` l'adresse de celui qui l'a contacté. Le ClientPolicyExecutor lit donc cet en-tête par la fin :

1. Il prend la dernière adresse, ajoutée par le routeur de l'hébergeur
2. Si cette adresse est celle d'un proxy de confiance (un pare-feu web par exemple), il prend celle juste avant, ajoutée par ce proxy

Si la requête contient plusieurs en-têtes `X-Forwarded-For`, il les réunit dans l'ordre de réception. L'accès est refusé si l'en-tête est absent ou si la valeur retenue n'est pas une adresse IP. `X-Real-IP` et l'adresse de la connexion ne sont pas utilisés.

### Proxies de confiance

L'option `trusted-proxies` contient les adresses de sortie du proxy placé devant le routeur, en blocs CIDR IPv4 séparés par des virgules. Elle est vide par défaut. Elle se règle avec une variable d'environnement, lue au démarrage de Keycloak :

```bash
KC_SPI_CLIENT_POLICY_EXECUTOR__DF_IP_WHITELIST_CLIENT__TRUSTED_PROXIES=192.0.2.241/32,192.0.2.242/32
```

- S'il manque une adresse de sortie du proxy, les clients qui passent par elle sont refusés
- Si un bloc est mal écrit, Keycloak ne démarre pas
- Le proxy doit ajouter l'adresse de l'appelant à la fin de l'en-tête. Un seul proxy de confiance est pris en compte par requête

### Limites

- Sans proxy, par exemple en local, les clients soumis à la restriction sont refusés
- Les plages sont en IPv4 : un client qui se connecte en IPv6 est refusé

## Logs

Le ClientPolicyExecutor génère des logs détaillés pour le débogage :

- **DEBUG** : Détail de la validation (client, adresse IP, plages autorisées)
- **INFO** : Accès autorisés et, au démarrage, liste des proxies de confiance (`Trusted proxies: [...]`)
- **WARN** : En-tête `X-Forwarded-For` absent ou inutilisable, plage mal écrite
- **ERROR** : Accès refusés, avec l'identifiant du client

## Tests

Le projet inclut des tests unitaires complets :

```bash
mvn test
```

Les tests couvrent :
- Validation des plages CIDR
- Gestion des cas limites
- Support des en-têtes de proxy
- Gestion des erreurs

## Développement

### Structure du projet

```
src/main/java/fr/dossierfacile/keycloak/
├── ClientIpRestrictionAuthenticator.java    # Authenticator principal
├── ClientIpRestrictionAuthenticatorFactory.java  # Factory pour l'enregistrement
└── IpValidationService.java                 # Service de validation IP

src/test/java/fr/dossierfacile/keycloak/
├── ClientIpRestrictionAuthenticatorTest.java  # Tests de l'authenticator
└── IpValidationServiceTest.java             # Tests du service de validation
```

### Compilation

```bash
mvn clean compile
```

### Construction du JAR

```bash
mvn clean package
```

## Déploiement

1. **Construire le projet** :
   ```bash
   mvn clean package
   ```

2. **Déployer dans Keycloak** :
   ```bash
   ./deploy-client-ip-restriction.sh
   ```

3. **Redémarrer Keycloak** pour charger le ClientPolicyExecutor

Si un proxy de confiance est placé devant le routeur, régler l'option `trusted-proxies` (voir « Proxies de confiance ») **avant** de déployer le JAR. Sinon, les clients qui passent par ce proxy sont refusés. Après le redémarrage, vérifier que la ligne de log `Trusted proxies: [...]` contient toutes les plages. Une liste vide signifie que Keycloak n'a pas lu la variable d'environnement.

## Compatibilité

- **Keycloak** : Testé avec les versions 26.7.2 et 26.8.4. La version 26.0 ignore la variable d'environnement de `trusted-proxies`
- **Java** : Version 17+
- **Maven** : Version 3.6+