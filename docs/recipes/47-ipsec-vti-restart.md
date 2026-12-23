# Relancer un tunnel IPsec routé (VTI)

## 1. Objectif

Relancer le tunnel IPsec routé (VTI) qui porte une passerelle tombée, sans toucher aux autres tunnels.
C'est l'action automatique d'un disaster Zabbix « Gateway <nom> Down ». On peut aussi la lancer à la main.
Module : `_modules/pfsense_ipsec.py`.

## 2. Prérequis

- Extensions synchronisées sur le pare-feu (`saltutil.sync_modules`, recette 02).
- `php` et le daemon IKE du système (`/usr/local/sbin/ipsec` en 2.4, `/usr/local/sbin/swanctl` à partir de 2.5).
- Compatible Python 3.7 : les 2.4.5 tournent sous Salt 2019.2.

## 3. Pillar

Aucun pillar : le module lit tout sur le pare-feu.

## 4. SLS

Aucun SLS : c'est une fonction d'exécution.

## 5. Commande

`salt gateway.<site> pfsense_ipsec.restart_vti <PASSERELLE> test=True`, puis la même sans `test=True`.

## 6. Sortie attendue en test=True

`result: None`, `comment: test: nothing run`, et dans `commands` les quatre commandes exactes :

| Version (`/etc/version`) | Interface | Connexion | Commandes |
|---|---|---|---|
| 2.4.x (stroke, `/var/etc/ipsec/ipsec.conf`) | `ipsec<ikeid × 1000 + index>` | `con<N>`, `reqid = N`, `installpolicy = no` | `ipsec down 'con<N>[*]'` … `ipsec up con<N>` |
| 2.5 et plus, CE et Plus (swanctl, `/var/etc/ipsec/swanctl.conf`) | `ipsec<reqid de la phase 2>` | `con<ikeid>`, un seul child avec `reqid = 5000 + reqid` et `policies = no` | `swanctl --terminate --ike con<ikeid>` … `swanctl --initiate --child con<ikeid>` |

Entre les deux, `pfctl -k 0.0.0.0/0 -k <pair>` puis `pfctl -k <pair> -k 0.0.0.0/0`.

## 7. Vérification

- `result: True` : SA IKE `ESTABLISHED` et child `INSTALLED` dans les 45 s.
- `result: False` : les commandes ont tourné mais le tunnel est toujours down. Lire `steps`.
- `result: None` : rien n'a été lancé. `comment` dit pourquoi : refus, passerelle pas `down` d'après dpinger, ou `test=True`.
- `applicable: False` : la passerelle n'est pas sur un VTI IPsec (WAN, OpenVPN…).

Refus sans rien lancer quand :

- la phase 1 porte une autre phase 2 active : la couper tuerait l'autre tunnel ;
- la phase 2 n'est pas en mode `vti` ;
- la connexion n'est pas dans la config chargée par le daemon, ou n'y est pas routée ;
- une autre phase 1 active va vers la même IP de pair : les `pfctl -k` couperaient son tunnel ;
- le pair se résout en plusieurs adresses ;
- le nœud est CARP `BACKUP` ;
- la version est illisible, ou la config du daemon ou son binaire est absent.

## 8. Retour arrière

Rien à défaire : si le tunnel ne remonte pas, pfSense le relance de lui-même (`auto = start` / `start_action = start`,
`dpdaction = restart`). À la main : Status > IPsec > Connect.

## 9. Pièges connus

- **Secrets.** La section `secrets` de swanctl.conf n'est jamais gardée par le parseur.
- **Ancien ipsec.conf.** Après une montée de version depuis 2.4, un vieux `/var/etc/ipsec/ipsec.conf` peut rester :
  c'est `/etc/version` qui décide.
- **Grain `version`.** Il perd les points (`290RELEASE`, `26072RELEASE`) : le module lit `/etc/version`.
- **Durée.** Jusqu'à ~2 min, attente comprise : donner `timeout=90` ou plus à l'appel salt-api.
