//! MITRE mapping: defensive work to D3FEND, deception to Engage. Names and ids
//! were checked against public copies on 22 Dec 2026.

use crate::detect::Jenis;
use crate::tahan::Aksi;

pub type Kode = (&'static str, &'static str);

/// D3FEND technique behind a kind of evidence. None: our own aggregate, or an
/// opinion, with no technique that honestly fits.
pub fn deteksi(j: Jenis) -> Option<Kode> {
    use Jenis::*;
    const POLA: Kode = ("D3-RAPA", "Resource Access Pattern Analysis");
    const ISI: Kode = ("D3-CSPP", "Client-server Payload Profiling");
    const SESI: Kode = ("D3-WSAA", "Web Session Activity Analysis");
    const LOGIN: Kode = ("D3-ANET", "Authentication Event Thresholding");
    const META: Kode = ("D3-PMAD", "Protocol Metadata Anomaly Detection");
    Some(match j {
        PathKontrol | BanyakPath404 | FileSensitif | ArtefakAgen | BorongJs | PetaSumber | ApiTanpaAset | BanyakDitolak | JalanObjek | ObjekBerurutan => POLA,
        PanenData | PanenRuteBaru => ("D3-UBA", "User Behavior Analysis"),
        Payload | TokenPalsu => ISI,
        Ritme | AlatDikenal | SidikPanas => META,
        SesiPindahKlien | DaftarLaluProbe => SESI,
        TebakSandi | SemprotSandi => LOGIN,
        Umpan => ("D3-DNR", "Decoy Network Resource"),
        KunciUmpan => ("D3-DUC", "Decoy User Credential"),
        AlertWazuh | BanyakTahap | Terhubung | SaranAi => return None,
    })
}

pub fn aksi(a: &Aksi) -> Option<Kode> {
    Some(match a {
        Aksi::Blokir(_) => ("D3-ITF", "Inbound Traffic Filtering"),
        Aksi::CabutSesi(_) => ("D3-ANCI", "Authentication Cache Invalidation"),
        Aksi::Isolasi(_) => ("D3-NI", "Network Isolation"),
        // Rate limiting has no D3FEND technique of its own that we could confirm.
        Aksi::Lambat(_) => return None,
    })
}

/// What Khandaq does on the deception side: (what, approach, activity).
pub const ENGAGE: &[(&str, Kode, Kode)] = &[
    ("Rute umpan yang ditanam di JavaScript", ("EAP0004", "Direct"), ("EAC0005", "Lures")),
    ("Kunci palsu unik per pengunjung", ("EAP0002", "Detect"), ("EAC0005", "Lures")),
    ("Data karangan di jawaban umpan", ("EAP0006", "Reassure"), ("EAC0011", "Pocket Litter")),
    ("Umpan memakai header aplikasi asli", ("EAP0006", "Reassure"), ("EAC0015", "Information Manipulation")),
    ("Memperlambat yang mencurigakan", ("EAP0005", "Disrupt"), ("EAC0016", "Network Manipulation")),
    ("Yang terjerat dilayani umpan, bukan aplikasi", ("EAP0005", "Disrupt"), ("EAC0020", "Isolation")),
    ("Sidik perilaku dari dalam umpan", ("EAP0001", "Collect"), ("EAC0004", "Network Analysis")),
    ("Pola lalu lintas wajar dipelajari dulu", ("EAP0003", "Prevent"), ("EAC0019", "Baseline")),
];

pub fn tabel() -> String {
    let mut s = String::from("## Pertahanan ke MITRE D3FEND\n\n| Khandaq | D3FEND |\n|---|---|\n");
    let k = |k: Option<Kode>| k.map_or("(tidak ada padanan yang pas)".to_string(), |k| format!("{} {}", k.0, k.1));
    for j in Jenis::SEMUA {
        s += &format!("| Deteksi: {} | {} |\n", j.info().0, k(deteksi(*j)));
    }
    use crate::model::Subject::Sidik;
    for (n, a) in [("memperlambat", Aksi::Lambat(Sidik(0))), ("memblokir", Aksi::Blokir(Sidik(0))), ("mencabut sesi", Aksi::CabutSesi(Sidik(0))), ("mengisolasi container", Aksi::Isolasi(String::new()))] {
        s += &format!("| Aksi: {n} | {} |\n", k(aksi(&a)));
    }
    s += "\n## Umpan ke MITRE Engage\n\n| Khandaq | Pendekatan | Aktivitas |\n|---|---|---|\n";
    for (n, p, a) in ENGAGE {
        s += &format!("| {n} | {} {} | {} {} |\n", p.0, p.1, a.0, a.1);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_these_have_no_counterpart() {
        let tanpa: Vec<_> = Jenis::SEMUA.iter().filter(|j| deteksi(**j).is_none()).collect();
        assert_eq!(tanpa, [&Jenis::AlertWazuh, &Jenis::BanyakTahap, &Jenis::Terhubung, &Jenis::SaranAi]);
        let t = tabel();
        assert!(Jenis::SEMUA.iter().all(|j| t.contains(j.info().0)));
    }
}
