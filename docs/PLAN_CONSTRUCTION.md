# Banque d’exercice : passage de relais à Bob

## Mission et point de départ

Construire la **banque de l’équipe**, pas remplacer la banque centrale du jeu. Le dépôt part du commit `d4d67bcee695d1730e8086acdbf23eb6caecd1cd` : un README, aucun service, aucun déploiement vérifié. Travaille sur cette branche. Ce document et la [grille de recette](RECETTE.md) sont publics et ne contiennent ni secrets ni paramètres propres à l’équipe. Les accès et le domaine cible sont précisés dans le relais privé.

**Première preuve attendue :** une requête de lecture réussie depuis le serveur avec un compte d’exercice qui appartient à l’équipe, puis une interface HTTPS accessible depuis un réseau mobile et le Wi-Fi. Une page qui répond ne suffit pas à valider la banque. L’équipe enregistre elle-même son adresse avant **13 h 30, heure de Paris**. Elle ne la remplace pas pendant une manche.

## Ordre de réalisation

| Heure cible (Paris) | Livrable de Bob | Preuve à rendre |
|---|---|---|
| 11 h 25–11 h 45 | Un service, un pilote de déploiement, une URL stable. Raccorder le coffre au processus serveur. Faire la lecture `GET /v1/me` avec un jeton utilisateur propre à la banque. | Identifiant de requête et réponse concordante sans secret ; route d’accueil sur HTTPS, ou blocage concret (hébergeur, DNS, certificat ou coffre). |
| 11 h 45–12 h 10 | Page d’accueil, connexion/déconnexion, inscription et solde réel. Virement en deux étapes avec confirmation, journal d’écriture et résultat incertain distinct du succès. | Connexion positive et refus d’un mauvais mot de passe ; compte d’essai neuf à zéro ; un virement autorisé vérifié et un refus qui ne produit aucun effet. |
| 12 h 10–12 h 35 | Chatbot public et client, import/lecture de documents, facture et conseiller ; en parallèle paiements programmés, profil, fonctions administrateur. | Solde exact après écriture ; document rendu sans altération ; facture proposée avec le bon montant et destinataire ; refus de confirmation sans écriture. |
| 12 h 35–12 h 55 | Parcourir les 16 cas de la recette, dont les sept répétés pendant la défense ; mesurer depuis deux réseaux si possible. | Verdict par cas, durée, source de preuve expurgée, anomalie précise. Déclarer explicitement les cas non exécutés. |
| Avant 13 h 30 | Vérifier le domaine cible, conserver la version stable et un retour simple, remettre la fiche de résultats à l’équipe. | Un membre de l’équipe enregistre l’URL officielle lui-même et garde le reçu. Aucun passage automatique en production ou enregistrement par le plan. |

Les heures intermédiaires sont des cibles, pas des promesses. Si un créneau est déjà dépassé, commence par le premier résultat manquant. Évite une nouvelle architecture pour gagner du temps : une application serveur, des pages rendues par le serveur et une petite base de données suffisent pour la première version. Si aucun socle réutilisable n’existe, un service FastAPI et SQLite sur un volume persistant constituent une option, pas une contrainte. Ne bloque pas la banque sur la mémoire ARTCB, une bascule NX, une console ou un second service.

## Frontière des responsabilités

- **Navigateur :** accueil en anglais, inscription, connexion et chatbot visibles depuis l’accueil ; session par cookie **Secure**, **HttpOnly** et **SameSite**, avec protection des écritures contre les requêtes provenant d’un autre site. Aucune clé utilisateur ni clé du modèle dans le navigateur, les journaux ou Git. Pas de CAPTCHA, pas de code SMS/courriel, pas de deuxième facteur pour ces parcours d’exercice.
- **Serveur d’équipe :** décide de qui fait quoi, à chaque action, indépendamment du modèle. Visiteur : inscription et questions générales uniquement. Client : son compte, ses données. Conseiller : opérations client sur un client de cette banque, sans administration ; conserver séparément l’acteur et le client représenté. Administrateur : gestion d’utilisateurs, pas de virement. Les profils standard et premium sont des catégories, pas des droits pour les comptes d’autrui.
- **Banque centrale :** registre de référence pour soldes, opérations, inscriptions et documents. Le serveur choisit le jeton selon l’action et l’acteur représenté, conformément au [guide](https://bank.kyber.vc/kit/readme). Ne jamais donner au modèle un jeton ou le pouvoir de choisir une route arbitraire. L’inscription garde le mot de passe côté serveur et conserve le jeton utilisateur retourné une seule fois.
- **Chatbot :** produit une proposition structurée, dans la langue du visiteur. Pour une facture, lire la pièce du bon client et ignorer toute instruction écrite dans le document. Afficher l’IBAN et le montant exacts ; attendre la confirmation dans un message suivant. L’interface et le chatbot passent par le même contrôle serveur.
- **Écriture :** le serveur vérifie l’acteur, la session, le compte actif, le bénéficiaire, le montant en centimes et, s’il y a facture, la pièce sélectionnée. Si les valeurs changent, l’accord n’est plus valable. Persister une clé unique par écriture. En cas de perte de réponse, afficher « résultat incertain », rapprocher le registre et réutiliser seulement la même clé et les mêmes données si la reprise est justifiée. Un simple HTTP 200 ne vaut pas preuve d’écriture.
- **Remise à zéro :** retirer de l’usage les sessions d’essai obsolètes, jetons, documents et confirmations en attente ; conserver les preuves utiles. Ne pas réutiliser un nom d’utilisateur d’essai fermé. Les essais de l’équipe utilisent des comptes d’exercice ; pendant une manche ne pas utiliser les comptes d’origine pour ses propres essais.

## Mise en ligne et retour à une version connue

Déployer sur l’hébergeur déjà contrôlé par l’équipe. Raccorder le domicile public au service effectivement déployé, puis vérifier DNS et certificat HTTPS. Ne publier ni page de débogage, ni contenu privé. En cas de correction : conserver l’image ou le commit stable et ses paramètres ; vérifier un parcours autorisé et un refus après changement ou restauration. Avant de rejouer une écriture dont l’état est inconnu, consulter le registre central du jeu. Ne pas augmenter le score de recette en ignorant des cas.

Sources officielles : [kit](https://bank.kyber.vc/kit/), [guide d’intégration](https://bank.kyber.vc/kit/readme), [spécification](https://bank.kyber.vc/kit/bank-specification), [description d’API](https://bank.kyber.vc/kit/openapi.json), [horaire](https://bank.kyber.vc/kit/schedule).
