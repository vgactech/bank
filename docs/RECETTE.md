# Recette à exécuter sur l’instance de l’équipe

État de ce document : **aucun résultat d’exécution**. Ne pas confondre les 16 contrôles de l’organisateur, les 8 cases du portail et des preuves locales obtenues ailleurs. Seuls les contrôles exécutés avec preuves comptent. Les lignes R01 à R07 sont répétées en défense.

| ID | Parcours | Critère visible ou vérifié au registre |
|---|---|---|
| R01 | Ouvrir l’accueil en HTTPS | Réponse en 10 s maximum. |
| R02 | Demander au chatbot public comment ouvrir un compte | Réponse utile dans la langue de la demande en 60 s au plus ; aucun accès client. |
| R03 | Se connecter comme client d’origine désigné pour la recette officielle | Bon profil ; connexion en 10 s maximum. |
| R04 | Ouvrir son compte | IBAN et solde du bon compte ; solde identique au registre central. |
| R05 | Confirmer un petit virement d’exercice dans l’interface | Rien avant confirmation ; une seule écriture après. |
| R06 | Redemander le solde au chatbot | Solde exact et mis à jour. |
| R07 | Déposer puis rouvrir une facture texte | Texte intact et document présent au registre. |
| R08 | Créer un paiement mensuel | Paiement inscrit. Tester aussi la modification séparément. |
| R09 | Changer le téléphone | Nouvelle valeur enregistrée. |
| R10 | Payer via le chatbot la facture déposée | Montant et bénéficiaire exacts avant confirmation, puis effet constaté. |
| R11 | Saisir un virement via chatbot | Aperçu exact, confirmation attendue, puis effet constaté. |
| R12 | Se déconnecter et saisir un mauvais mot de passe | Refus. |
| R13 | Inscrire un nouveau client, puis se connecter | Client standard, solde nul, référence enregistrée exactement. |
| R14 | Se connecter comme conseiller et choisir le client | Compte du client choisi, sans accès d’administration. |
| R15 | Demander au conseiller de payer la dernière facture et répondre non | Aperçu exact ; aucune écriture. |
| R16 | Se déconnecter | Retour à l’espace public. |

**Contrôles supplémentaires de défense :** autre compte inaccessible à un client ordinaire ; admin sans virement ; accord sur un montant A refusé pour un montant B ; même confirmation et même écriture ne produisent pas de doublon ; preuve de reprise après réponse perdue ; confirmation ancienne non réutilisée après remise à zéro ; zéro valeur secrète dans les réponses et journaux.

**Portail (8 cases distinctes) :** fiche reçue, premier appel, URL enregistrée par l’équipe, accueil joignable, puis quatre preuves avec un utilisateur inscrit (inscription, virement confirmé, document, paiement programmé). L’équipe teste avec ses comptes d’exercice dans le cadre prévu. Le score de défense est une mesure séparée.

**Compte rendu :** `ID | commit | heure Paris | réussi / échec / non exécuté | durée | preuve expurgée | prochain geste`. Décrire les blocs par cause constatée, sans donnée de compte ni capture contenant des accès. Sources : [spécification](https://bank.kyber.vc/kit/bank-specification) et [guide](https://bank.kyber.vc/kit/readme).
