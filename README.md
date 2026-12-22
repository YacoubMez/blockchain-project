# Étude théorique : courbes elliptiques, ECDSA, EdDSA, ECDLP

Synthèse pour l'étape (a) du projet. Chaque section renvoie au code correspondant.

---

## 1. Structures algébriques utilisées

**Groupe.** Un groupe (G, ·) est un ensemble muni d'une loi associative, avec un élément neutre et des inverses. Il est *abélien* si la loi est commutative. L'*ordre* de G est son nombre d'éléments ; l'ordre d'un élément g est le plus petit k > 0 tel que gᵏ = e.
Théorème de Lagrange : l'ordre d'un sous-groupe divise l'ordre du groupe. Si l'ordre de G est premier, G est cyclique et tout élément non neutre l'engendre.

**Anneau ℤ/nℤ et corps fini 𝔽ₚ.** Pour p premier, ℤ/pℤ = 𝔽ₚ est un corps : tout élément non nul est inversible.
- Inverse : algorithme d'Euclide étendu, ou petit théorème de Fermat a⁻¹ = aᵖ⁻² mod p (`pow(a, -1, m)` en Python).
- Carrés : a est un carré non nul ssi a^((p−1)/2) = 1 (critère d'Euler). Si p ≡ 3 (mod 4), une racine est a^((p+1)/4) (utilisé par `decompress` pour secp256k1). Si p ≡ 5 (mod 8) (Ed25519), on prend a^((p+3)/8) puis on corrige par √−1 = 2^((p−1)/4) (voir `recover_x`).

**Les deux groupes qui nous intéressent.**
- Les scalaires (clés privées, nonces) vivent dans ℤ/nℤ où n est l'ordre du point de base (n est premier, donc ℤ/nℤ est aussi un corps : s⁻¹ mod n existe).
- Les points d'une courbe elliptique E(𝔽ₚ) forment un groupe abélien fini. Le point de base G engendre un sous-groupe cyclique d'ordre premier n. Le **cofacteur** est h = #E(𝔽ₚ) / n.

**Théorème de Hasse.** |#E(𝔽ₚ) − (p + 1)| ≤ 2√p : l'ordre du groupe est proche de p.

---

## 2. Les deux familles de courbes

### 2.1 Weierstrass (secp256k1) : `ecdsa_scratch.py`

Équation y² = x³ + ax + b sur 𝔽ₚ, avec 4a³ + 27b² ≠ 0 (courbe non singulière). Le point à l'infini 𝒪 est le neutre.

Loi de groupe (points P = (x₁, y₁), Q = (x₂, y₂)) :
- −P = (x₁, −y₁) ; P + (−P) = 𝒪.
- Si P ≠ ±Q : λ = (y₂ − y₁)/(x₂ − x₁). Si P = Q : λ = (3x₁² + a)/(2y₁).
- x₃ = λ² − x₁ − x₂ ; y₃ = λ(x₁ − x₃) − y₁.

La formule a **des cas particuliers** (addition / doublement / points opposés / infini) : c'est le `if` de `Curve.add`. Ils compliquent l'implémentation en temps constant.

**secp256k1** : p = 2²⁵⁶ − 2³² − 977, a = 0, b = 7, n ≈ 2²⁵⁶ (premier), h = 1.
Propriété utile : j-invariant 0, donc endomorphisme efficace (méthode GLV) pour accélérer la multiplication scalaire.

### 2.2 Edwards tordue (Ed25519) : `eddsa_scratch.py`

Équation a·x² + y² = 1 + d·x²y², avec a = −1 et d = −121665/121666, sur p = 2²⁵⁵ − 19.
- Neutre : (0, 1). Opposé de (x, y) : (−x, y).
- Loi d'addition **unifiée** :
  x₃ = (x₁y₂ + y₁x₂)/(1 + d·x₁x₂y₁y₂),  y₃ = (y₁y₂ − a·x₁x₂)/(1 − d·x₁x₂y₁y₂).
- **Complète** quand a est un carré et d un non-carré dans 𝔽ₚ (Bernstein, Birkner, Joye, Lange, Peters 2008, thm 3.3, résultat admis ici) : les dénominateurs ne s'annulent jamais, donc la *même* formule marche pour l'addition, le doublement, le neutre et les points opposés, sans aucun `if`. Ici p ≡ 1 (mod 4) donc −1 est bien un carré, et d est un non-carré.
- Coordonnées étendues (X : Y : Z : T), x = X/Z, y = Y/Z, XY = ZT : addition sans inversion (la seule inversion est faite à la fin, pour compresser).
- Ordre du groupe : #E = 8·q avec q = 2²⁵² + 27742317777372353535851937790883648493 premier. **Cofacteur h = 8.**
- Cette courbe est birationnellement équivalente à Curve25519 (forme de Montgomery, utilisée pour l'échange de clés X25519).

### 2.3 Comparaison mathématique

| | secp256k1 | Ed25519 |
|---|---|---|
| Forme | Weierstrass courte | Edwards tordue |
| Équation | y² = x³ + 7 | −x² + y² = 1 + d·x²y² |
| Corps 𝔽ₚ | p = 2²⁵⁶ − 2³² − 977 (p ≡ 3 mod 4) | p = 2²⁵⁵ − 19 (p ≡ 5 mod 8) |
| Ordre du sous-groupe | n ≈ 2²⁵⁶ | q ≈ 2²⁵² |
| Cofacteur | 1 | 8 |
| Neutre | point à l'infini (hors courbe affine) | (0, 1), point normal |
| Formule d'addition | avec cas particuliers | unifiée et complète |
| Coordonnées rapides | jacobiennes | étendues |
| Sécurité générique (rho) | ≈ 2¹²⁸ | ≈ 2¹²⁶ |
| Clé publique | 33 o (compressée) | 32 o |
| Signature | 64 o (r ‖ s) | 64 o (R ‖ S) |
| Schéma | ECDSA | EdDSA (type Schnorr) |
| Nonce | aléatoire ou RFC 6979 | déterministe H(prefix ‖ M) |
| Hachage | SHA-256 | SHA-512 |
| Vérification | 1 inversion mod n + 2 mult. scalaires | 2 mult. scalaires, aucune inversion mod q |
| Malléabilité | oui : (r, s) ↔ (r, n−s) (corrigée par low-s) | S ≥ q refusé |

---

## 3. Le problème du logarithme discret (ECDLP) : `ecdlp.py`

**Définition.** Étant donnés G (d'ordre n) et Q = d·G, retrouver d ∈ [0, n). Dans un groupe additif, calculer d·G est facile (double-and-add, O(log d) opérations) ; l'inverse n'a pas d'algorithme sous-exponentiel connu pour les courbes bien choisies (contrairement à la factorisation ou au DLP dans 𝔽ₚ*, où existent des algorithmes de calcul d'indice).

**Baby-Step Giant-Step (Shanks).** Soit m = ⌈√n⌉ et d = i·m + j (0 ≤ i, j < m). Alors Q − i·m·G = j·G.
1. Baby steps : stocker (jG → j) pour j = 0 … m−1.
2. Giant steps : calculer Q − i·(mG) pour i = 0, 1, … jusqu'à trouver une valeur dans la table.
Complexité : O(√n) temps **et** O(√n) mémoire. Pour n ≈ 2²⁵⁶ : 2¹²⁸ points à stocker, irréaliste.

**Rho de Pollard.** On parcourt une marche pseudo-aléatoire Xₖ = aₖG + bₖQ (les coefficients sont mis à jour à chaque pas). Comme l'ensemble des points est fini, la suite boucle (paradoxe des anniversaires) : Xᵢ = Xⱼ avec (aᵢ, bᵢ) ≠ (aⱼ, bⱼ). Alors (aᵢ − aⱼ)G = (bⱼ − bᵢ)·d·G et
 d = (aᵢ − aⱼ)(bⱼ − bᵢ)⁻¹ mod n.
Nombre de pas attendu ≈ √(πn/2) ≈ 1,25·√n, mémoire négligeable (détection de cycle de Floyd ou de Brent, ou points distingués pour paralléliser).

**Pohlig–Hellman.** Si n = ∏ pᵢ^eᵢ, le DLP se ramène à des DLP dans des sous-groupes d'ordre pᵢ : le coût est dominé par le plus grand facteur premier. D'où l'exigence que l'ordre de G soit **premier** (ou presque) : c'est le cas pour secp256k1 (h = 1) et pour le sous-groupe d'ordre q d'Ed25519.

**Courbes à éviter.** Courbes anomales (#E = p, attaque de Smart en temps polynomial), courbes à petit degré de plongement (attaque MOV / Frey–Rück). Les deux courbes étudiées y échappent.

**Niveau de sécurité.** √(2²⁵⁶) = 2¹²⁸ opérations pour secp256k1, ≈ 2¹²⁶ pour Ed25519 (n ≈ 2²⁵²). Notre démonstration (`python3 ecdlp.py`) confirme la croissance en √n sur de petites courbes, puis extrapole : à ~10⁶ opérations/s, 2¹²⁸ opérations prennent ~10³² s.

---

## 4. Preuves de correction

### 4.1 ECDSA (fonctions `sign` et `verify`)

Paramètres : courbe, G d'ordre premier n, clé privée d ∈ [1, n−1], clé publique Q = dG, z = SHA-256(M) (entier).

*Signature.* Choisir k ∈ [1, n−1] ; R = kG ; r = x(R) mod n ; s = k⁻¹(z + r·d) mod n. Refaire si r = 0 ou s = 0. La signature est (r, s).

*Vérification.* Vérifier r, s ∈ [1, n−1]. Calculer w = s⁻¹ mod n, u₁ = z·w, u₂ = r·w (mod n), X = u₁G + u₂Q. Accepter ssi x(X) mod n = r.

**Théorème.** Une signature produite honnêtement est acceptée.
*Preuve.* Comme nG = 𝒪, les scalaires se calculent modulo n. Alors
 X = u₁G + u₂Q = (z + r·d)·w·G = (z + r·d)·s⁻¹·G.
Or s = k⁻¹(z + r·d), donc s⁻¹ = k·(z + r·d)⁻¹ (ce qui exige z + r·d ≢ 0, c'est-à-dire s ≠ 0). D'où
 X = (z + r·d)·k·(z + r·d)⁻¹·G = k·G = R,
et x(X) mod n = x(R) mod n = r. ∎

**Malléabilité.** Si (r, s) est valide, alors (r, n − s) l'est aussi : w′ = −w, u₁′ = −u₁, u₂′ = −u₂, donc X′ = −X et x(X′) = x(X). Contre-mesure *low-s* : n'accepter que s ≤ n/2 (`verify(..., low_s=True)`).

**Réutilisation du nonce.** Si deux messages (z₁, z₂) sont signés avec le même k, alors r est identique et s₁ − s₂ = k⁻¹(z₁ − z₂), donc k = (z₁ − z₂)(s₁ − s₂)⁻¹ puis d = (s₁·k − z₁)·r⁻¹ mod n. (Voir `attacks.py`.) **Nonce biaisé** : même quelques bits connus de k sur de nombreuses signatures suffisent (problème du nombre caché, résolu par réseaux / LLL).

**Contrôles indispensables.** Vérifier que Q est sur la courbe (sinon attaque par courbe invalide) et que r, s sont dans [1, n−1].

### 4.2 EdDSA / Ed25519 (fonctions `sign` et `verify`)

Paramètres : B point de base d'ordre q, clé secrète k (32 octets), H = SHA-512.
- (h₀ ‖ h₁) = H(k). a = h₀ « clampé » : on met à 0 les 3 bits de poids faible et le bit 255, et à 1 le bit 254. A = aB.
- *Signature de M.* r = H(h₁ ‖ M) mod q ; R = rB ; h = H(R ‖ A ‖ M) mod q ; S = (r + h·a) mod q. Signature = (R, S).
- *Vérification.* Accepter ssi S·B = R + h·A.

**Théorème.** Une signature honnête est acceptée.
*Preuve.* Comme qB = 𝒪, on peut calculer les scalaires modulo q :
 S·B = (r + h·a)·B = rB + h·(aB) = R + h·A. ∎

**Variante avec cofacteur.** On vérifie 8·S·B = 8·R + 8·h·A. Elle est impliquée par l'équation précédente (on multiplie par 8), donc une signature honnête passe aussi, mais elle accepte *davantage* de signatures (celles dont R a une composante de torsion).

**Pourquoi le clampage.** Le bit de poids faible à 0 sur 3 bits rend a multiple de 8, donc A = aB reste dans le sous-groupe d'ordre q (la composante de torsion est annulée). Le bit 254 fixé donne un scalaire de longueur fixe, ce qui aide les implémentations en temps constant.

**Pourquoi h = H(R ‖ A ‖ M).** Lier la signature à R, à la clé publique A et au message évite les attaques par substitution de clé et par recombinaison de signatures.

**Nonce déterministe.** r = H(h₁ ‖ M) dépend du message et d'un secret pseudo-aléatoire : deux messages différents donnent deux nonces différents, et le même message redonne la même signature. Aucun générateur aléatoire n'est requis à la signature.

### 4.3 Remarque sur les preuves de sécurité
EdDSA est de type Schnorr : sa sécurité (infalsifiabilité sous attaque à messages choisis) se réduit au ECDLP dans le modèle de l'oracle aléatoire (lemme de bifurcation de Pointcheval–Stern). Pour ECDSA, les preuves sont plus délicates et reposent sur des hypothèses supplémentaires (modèle du groupe générique, Brown 2005).

---

## 5. Fonctions de hachage et arbres de Merkle : `blockchain.py`

- **SHA-256 / SHA-512** : résistance aux préimages, aux secondes préimages et aux collisions (~2¹²⁸ opérations pour SHA-256). Elles servent à : chaîner les blocs (le hachage du bloc précédent est dans l'en-tête), la preuve de travail (hachage commençant par d zéros hexadécimaux, ~16ᵈ essais), la dérivation d'adresses et les nonces EdDSA.
- **Arbre de Merkle** : chaque feuille est le hachage d'une transaction ; chaque noeud interne est H(gauche ‖ droite) ; la racine résume tout le bloc. Preuve d'appartenance d'une transaction en O(log n) hachages. Modifier une seule transaction change la racine, donc l'en-tête, donc la preuve de travail et tous les blocs suivants.
- **Faiblesse connue** : si le nombre de feuilles est impair, on duplique la dernière ; ainsi [a, b, c] et [a, b, c, c] ont la même racine (CVE-2012-2459). Contre-mesure appliquée ici : un bloc contenant deux transactions identiques est rejeté (`apply_block`).

---

## 6. Correspondance théorie / code

| Notion | Code |
|---|---|
| Inverse modulaire, racine carrée | `inv`, `decompress`, `recover_x` |
| Loi de groupe Weierstrass | `Curve.add` |
| Loi d'addition d'Edwards | `eddsa_scratch.point_add` |
| Double-and-add / échelle de Montgomery | `Curve.mul`, `Curve.mul_ladder`, `point_mul` |
| Nonce RFC 6979 | `rfc6979_k` |
| ECDSA / EdDSA | `ecdsa_scratch.sign/verify`, `eddsa_scratch.sign/verify` |
| Cofacteur, torsion, vérification stricte | `torsion_points`, `is_small_order`, `in_prime_subgroup`, `verify(strict=...)` |
| BSGS, rho de Pollard | `ecdlp.bsgs`, `ecdlp.pollard_rho` |
| Attaques sur ECDSA | `attacks.py` |
| Attaques / défauts EdDSA, canaux auxiliaires | `eddsa_security.py` |
| Merkle, PoW, validation | `blockchain.py`, `test_chain.py` |

## 7. Références
- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*.
- RFC 6979, *Deterministic Usage of DSA and ECDSA*.
- SEC 2, *Recommended Elliptic Curve Domain Parameters* (secp256k1).
- Bernstein, Duif, Lange, Schwabe, Yang, *High-speed high-security signatures* (Ed25519, 2011).
- Bernstein, Birkner, Joye, Lange, Peters, *Twisted Edwards Curves* (2008).
- Chalkias, Garillot, Nikolaenko, *Taming the many EdDSAs* (2020) : divergences entre vérificateurs.
- Howgrave-Graham, Smart, *Lattice attacks on digital signature schemes* (2001).
