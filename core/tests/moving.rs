use rand::{RngExt, seq::SliceRandom};
use vantakey_core::{
    engine::*,
    moving::{Collector, Grain, Heard, Sender},
};

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + i / 7) as u8).collect()
}

#[test]
fn arrives_with_no_losses_in_the_fewest_frames() {
    for grain in [Grain::Fine, Grain::Coarse] {
        for n in [1, 239, 240, 241, 600, 13_600, 40_000, 64 * 1024] {
            let sent = Sender::new(&data(n), grain).unwrap();
            let mut got = Collector::default();
            for i in 0..sent.parts() {
                match got.add(sent.text(i).as_bytes()) {
                    Heard::Progress(have, need) => assert!(have <= need && need == sent.parts()),
                    Heard::Done => assert_eq!(i + 1, sent.parts()),
                    Heard::NotOurs => panic!("refused its own frame"),
                }
            }
            assert_eq!(got.take().unwrap(), data(n));
        }
    }
    assert_eq!(Sender::new(&data(64 * 1024 + 1), Grain::Fine).err(), Some(Error::TooLarge));
    assert_eq!(Sender::new(&[], Grain::Fine).err(), Some(Error::Malformed));
}

#[test]
fn survives_a_bad_camera() {
    let mut rng = rand::rng();
    let key = data(13_600);
    let sent = Sender::new(&key, Grain::Fine).unwrap();
    let (mut worst, mut total) = (0, 0);
    for _ in 0..200 {
        // Starts at a random moment, sees only some frames, some of them twice,
        // slightly out of order, with other QR codes in between.
        let start = rng.random_range(0..5000);
        let mut order: Vec<u32> = (start..start + 400).filter(|_| rng.random_bool(0.6)).collect();
        for near in order.chunks_mut(4) {
            near.shuffle(&mut rng);
        }
        let mut got = Collector::default();
        let mut used = 0;
        for i in order {
            assert_eq!(got.add(b"HTTPS://EXAMPLE.COM"), Heard::NotOurs);
            let t = sent.text(i);
            got.add(t.as_bytes());
            used += 1;
            if got.add(t.as_bytes()) == Heard::Done {
                break;
            }
        }
        assert_eq!(got.take().unwrap(), key);
        worst = worst.max(used);
        total += used;
    }
    println!("{} parts, average {:.1}, worst {worst}", sent.parts(), total as f64 / 200.0);
    assert!(worst <= sent.parts() + 4);
}

#[test]
fn another_key_starts_over_and_junk_never_crashes() {
    let (a, b) = (data(5000), data(7000));
    let (sa, sb) = (Sender::new(&a, Grain::Fine).unwrap(), Sender::new(&b, Grain::Coarse).unwrap());
    let mut got = Collector::default();
    for i in 0..5 {
        got.add(sa.text(i).as_bytes());
    }
    for i in 0..sb.parts() {
        got.add(sb.text(i).as_bytes());
    }
    assert_eq!(got.take().unwrap(), b);

    let mut rng = rand::rng();
    let good = sa.text(3);
    for _ in 0..5000 {
        let mut t = good.clone().into_bytes();
        let at = rng.random_range(0..t.len());
        t[at] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"[rng.random_range(0..45)];
        if rng.random_bool(0.2) {
            t.truncate(at);
        }
        got.add(&t);
        got.take();
    }
}

#[test]
fn the_drawn_code_can_be_read_back() {
    let me = make_key("Nightjar", b"velvet orbit cactus ninety lamp", Kind::Quantum, 16).unwrap();
    for grain in [Grain::Fine, Grain::Coarse] {
        let sent = Sender::new(&me.public, grain).unwrap();
        let mut got = Collector::default();
        for i in 0..sent.parts() + 3 {
            let (width, squares) = sent.frame(i).unwrap();
            assert_eq!(width, if grain == Grain::Fine { 77 } else { 57 });
            let (scale, edge) = (4, 4);
            let side = (width + 2 * edge) * scale;
            let mut image = rqrr::PreparedImage::prepare_from_greyscale(side, side, |x, y| {
                let (x, y) = ((x / scale).wrapping_sub(edge), (y / scale).wrapping_sub(edge));
                if x < width && y < width && squares[y * width + x] == 1 { 0 } else { 255 }
            });
            let found = image.detect_grids();
            assert_eq!(found.len(), 1);
            let (_, text) = found[0].decode().unwrap();
            assert_eq!(text, sent.text(i));
            if got.add(text.as_bytes()) == Heard::Done {
                break;
            }
        }
        assert_eq!(got.take().unwrap(), me.public);
        println!("{} byte key: {} parts, {grain:?}", me.public.len(), sent.parts());
    }
}

#[test]
fn the_c_interface_carries_a_key_across() {
    use std::ptr;
    use vantakey_core::ffi::*;

    fn lend(b: &[u8]) -> VkSlice {
        VkSlice { ptr: b.as_ptr(), len: b.len() }
    }
    fn empty() -> VkBuf {
        VkBuf { ptr: ptr::null_mut(), len: 0 }
    }
    unsafe fn copy(b: &VkBuf) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec()
    }

    let key = data(13_600);
    unsafe {
        let (mut sender, mut parts) = (ptr::null_mut(), 0);
        assert_eq!(vk_sender_new(lend(&key), false, &mut sender, &mut parts), 0);
        assert_eq!(parts, 29);
        let (mut squares, mut width) = (empty(), 0);
        assert_eq!(vk_sender_frame(sender, 3, &mut squares, &mut width), 0);
        assert_eq!((width, squares.len), (77, 77 * 77));
        vk_free(squares);
        assert_eq!(vk_sender_frame(ptr::null(), 3, &mut empty(), &mut width), Error::Engine as i32);
        vk_sender_free(sender);
        vk_sender_free(ptr::null_mut());

        let collector = vk_collector_new();
        let sent = Sender::new(&key, Grain::Fine).unwrap();
        let (mut have, mut need, mut out) = (0, 0, empty());
        assert_eq!(vk_collector_take(collector, &mut out), Error::Malformed as i32);
        assert_eq!(vk_collector_add(collector, lend(b"hi"), &mut have, &mut need), VK_NOT_OURS);
        for i in 0..parts {
            let code = vk_collector_add(collector, lend(sent.text(i).as_bytes()), &mut have, &mut need);
            assert_eq!(code, if i + 1 == parts { 1 } else { 0 });
        }
        assert_eq!((have, need), (28, 29));
        assert_eq!(vk_collector_take(collector, &mut out), 0);
        assert_eq!(copy(&out), key);
        vk_free(out);
        assert_eq!(vk_collector_take(collector, &mut empty()), Error::Malformed as i32);
        vk_collector_free(collector);

        let me = make_key("Nightjar", b"velvet orbit cactus ninety lamp", Kind::Quantum, 16).unwrap();
        let (mut contact, mut words, mut merged) = (empty(), empty(), empty());
        assert_eq!(vk_contact_key(lend(&me.public), &mut contact), 0);
        assert_eq!(copy(&contact), me.public);
        assert_eq!(vk_contact_key(lend(&me.secret), &mut empty()), Error::Malformed as i32);
        assert_eq!(vk_safety_words(lend(&me.public), &mut words), 0);
        assert_eq!(copy(&words), safety_words(&me.public).unwrap().into_bytes());
        assert_eq!(vk_merge_keys(lend(&me.public), lend(&me.public), &mut merged), 0);
        assert_eq!(copy(&merged), me.public);
        for b in [contact, words, merged] {
            vk_free(b);
        }
    }
}
