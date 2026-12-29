use ddcore::{base::*, blindrsa, elgamal::*, shuffle};

fn quorum(ctx: &str, x: &[S], ids: &[usize], bases: &[P]) -> Vec<Partial> {
    ids.iter().map(|&i| use_share(ctx, i, &x[i - 1], bases)).collect()
}

#[test]
fn any_seven_of_twelve_open_and_six_cannot() {
    let (rec, x) = make_split_key("enc", "t", 12, 7);
    let keys = rec.check("enc", "t").unwrap();
    let m = h2g("m", &[]);
    let ct = Ct::enc(&keys.pk, &m, &random_scalar());
    for ids in [[1, 2, 3, 4, 5, 6, 7], [6, 7, 8, 9, 10, 11, 12], [12, 1, 11, 3, 9, 5, 7]] {
        let parts = quorum("d", &x, &ids, &[ct.a]);
        assert_eq!(decrypt("d", &keys, &[ct], &parts).unwrap()[0], m);
    }
    assert!(decrypt("d", &keys, &[ct], &quorum("d", &x, &[1, 2, 3, 4, 5, 6], &[ct.a])).is_err());
    // Six real shares plus a repeat, or plus a made-up one, are refused too.
    let mut parts = quorum("d", &x, &[1, 2, 3, 4, 5, 6, 6], &[ct.a]);
    assert!(decrypt("d", &keys, &[ct], &parts).is_err());
    parts[6] = use_share("d", 7, &random_scalar(), &[ct.a]);
    assert!(decrypt("d", &keys, &[ct], &parts).unwrap_err().contains("holder 7 is false"));
}

#[test]
fn a_share_proof_is_tied_to_its_purpose_and_its_list() {
    let (rec, x) = make_split_key("enc", "t", 5, 3);
    let keys = rec.check("enc", "t").unwrap();
    assert!(rec.check("tag", "t").is_err());
    let bases = [h2g("a", &[]), h2g("b", &[])];
    let p = use_share("one", 1, &x[0], &bases);
    assert!(check_share("one", &keys.shares[0], &bases, &p).is_ok());
    assert!(check_share("two", &keys.shares[0], &bases, &p).is_err());
    assert!(check_share("one", &keys.shares[1], &bases, &p).is_err());
    assert!(check_share("one", &keys.shares[0], &[bases[1], bases[0]], &p).is_err());
}

#[test]
fn only_listed_choices_can_be_sealed() {
    let pk = g(&random_scalar());
    let opts = [h2g("yes", &[]), h2g("no", &[]), h2g("abstain", &[])];
    for pick in 0..3 {
        let r = random_scalar();
        let ct = Ct::enc(&pk, &opts[pick], &r);
        let p = prove_choice("c", &pk, &ct, &opts, pick, &r);
        assert!(check_choice("c", &pk, &ct, &opts, &p).is_ok());
        assert!(check_choice("other", &pk, &ct, &opts, &p).is_err());
        // Five votes in one envelope.
        let heavy = Ct::enc(&pk, &(opts[pick] * S::from(5u8)), &r);
        let p = prove_choice("c", &pk, &heavy, &opts, pick, &r);
        assert!(check_choice("c", &pk, &heavy, &opts, &p).is_err());
    }
}

#[test]
fn order_bits_add_up() {
    let x = random_scalar();
    let pk = g(&x);
    for v in [0u64, 1, 2, 77, 65535] {
        let (cts, proof, r) = prove_bits("o", &pk, v);
        let sum = check_bits("o", &pk, &cts, &proof).unwrap();
        assert_eq!(sum, Ct::enc(&pk, &g(&S::from(v)), &r));
        let mut bad = cts.clone();
        bad[3].b += g(&S::ONE);
        assert!(check_bits("o", &pk, &bad, &proof).is_err());
    }
}

#[test]
fn shuffles_verify_and_every_kind_of_cheat_fails() {
    let x = random_scalar();
    let pk = g(&x);
    for (n, width) in [(1, 1), (2, 3), (9, 1), (20, 12)] {
        let input: Vec<Row> = (0..n)
            .map(|i| (0..width).map(|w| Ct::enc(&pk, &h2g("m", &[&[i as u8, w as u8]]), &random_scalar())).collect())
            .collect();
        let (out, proof) = shuffle::mix("s", "e", &pk, &input);
        assert!(shuffle::check("s", "e", &pk, &input, &out, &proof).is_ok());
        assert!(shuffle::check("s2", "e", &pk, &input, &out, &proof).is_err());
        // Same contents, in some order.
        let open = |rows: &[Row]| {
            let mut v: Vec<_> = rows.iter().map(|r| r.iter().map(|c| (c.b - c.a * x).compress().to_bytes()).collect::<Vec<_>>()).collect();
            v.sort();
            v
        };
        assert_eq!(open(&input), open(&out));
        // A mixer who swaps in a row of their own.
        let mut bad = out.clone();
        bad[0][width - 1] = Ct::enc(&pk, &h2g("mine", &[]), &random_scalar());
        assert!(shuffle::check("s", "e", &pk, &input, &bad, &proof).is_err());
        if n > 1 {
            // Honestly proving a dishonest shuffle: drop one row, repeat another.
            let perm: Vec<usize> = (0..n).map(|i| if i == 1 { 0 } else { i }).collect();
            let rho = vec![vec![S::ZERO; width]; n];
            let dup: Vec<Row> = perm.iter().map(|&j| input[j].clone()).collect();
            let forged = shuffle::prove("s", "e", &pk, &input, &dup, &perm, &rho);
            assert!(shuffle::check("s", "e", &pk, &input, &dup, &forged).is_err());
        }
        if width > 1 && n > 1 {
            // Moving one column on its own would glue my token to your vote.
            let mut bad = out.clone();
            let t = bad[0][0];
            bad[0][0] = bad[1][0];
            bad[1][0] = t;
            assert!(shuffle::check("s", "e", &pk, &input, &bad, &proof).is_err());
        }
    }
}

#[test]
fn three_of_five_auditors_sign_blind_and_two_cannot() {
    let (pk, shares) = blindrsa::deal(5, 3);
    let msg = b"token";
    let (z, b) = blindrsa::blind(&pk, msg);
    let part = |i: usize| blindrsa::sign_part(&pk, &shares[i], 5, &z);
    for set in [[0, 1, 2], [2, 3, 4], [4, 0, 3]] {
        let sig = blindrsa::join_parts(&pk, 5, &z, &set.map(part)).unwrap();
        let s = blindrsa::unblind(&pk, &b, &sig);
        assert!(blindrsa::verify(&pk, msg, &s));
        assert!(!blindrsa::verify(&pk, b"other", &s));
        assert_eq!(blindrsa::from_points(&blindrsa::to_points(&s)), s);
        let mut t = s.clone();
        t[9] ^= 1;
        assert!(!blindrsa::verify(&pk, msg, &t));
    }
    let two = blindrsa::join_parts(&pk, 5, &z, &[part(0), part(1)]).unwrap();
    assert!(!blindrsa::verify(&pk, msg, &blindrsa::unblind(&pk, &b, &two)));
    // The auditors' view has nothing in common with the finished token.
    let (z2, _) = blindrsa::blind(&pk, msg);
    assert_ne!(z, z2);
}
