//! 換過去的節點在哪一個國家（3.8.0）：公開頁與設定頁的地圖用來分「改走台灣」與「改走鄰近國家」。
//!
//! 依據是回應標頭寫的機房代碼；沒有的時候看是拿哪一國的網段問到的（只代表「問的位置」，不一定是節點的位置）。
//! 跟量到的延遲矛盾時以延遲為準，寫不明。

/// 國家代碼、從台灣出發最快也要的毫秒數（光在光纖裡來回，約 100 公里 1 毫秒）
fn floor_ms(country: &str) -> f64 {
    match country {
        "JP" => 6.0, // 沖繩；本島的城市另外看機房代碼
        "HK" | "MO" | "CN" => 6.0,
        "PH" => 9.0,
        "KR" => 13.0,
        "VN" | "TH" => 15.0,
        "SG" | "MY" => 28.0,
        _ => 0.0,
    }
}

/// 鄰近國家的機房代碼（台灣的由 `providers::is_tw_pop` 判斷；其他地方的不算鄰近）
pub fn country_of_pop(pop: &str) -> Option<&'static str> {
    let p = pop.get(..3)?.to_ascii_uppercase();
    Some(match p.as_str() {
        "NRT" | "HND" | "TYO" | "KIX" | "ITM" | "OSA" | "FUK" | "OKA" | "NGO" | "CTS" => "JP",
        "HKG" => "HK",
        "MFM" => "MO",
        "CAN" | "SZX" | "SHA" | "PVG" | "PEK" | "PKX" | "XMN" | "FOC" => "CN",
        "ICN" | "SEL" | "GMP" | "PUS" => "KR",
        "SIN" | "QPG" => "SG",
        "MNL" | "CEB" => "PH",
        "KUL" | "JHB" => "MY",
        "BKK" => "TH",
        "SGN" | "HAN" => "VN",
        _ => return None,
    })
}

/// 預設的鄰近網段是哪一國的（`cdn.ecs.nearSubnets`；自己加的認不得，當不明）
fn country_of_subnet(subnet: &str) -> Option<&'static str> {
    const NETS: [(&str, &str); 9] = [
        ("219.76.", "HK"),
        ("133.13.", "JP"),
        ("133.5.", "JP"),
        ("60.56.", "JP"),
        ("211.129.14.", "JP"),
        ("168.126.63.", "KR"),
        ("202.92.128.", "PH"),
        ("165.21.83.", "SG"),
        ("202.96.128.", "CN"),
    ];
    NETS.iter().find(|(n, _)| subnet.starts_with(n)).map(|x| x.1)
}

/// 回應標頭寫的機房代碼（前三個英文字母；標頭是不可信的文字，不像代碼的不收）
pub fn pop_of(provider: &str, r: &kuroshio_net::probe::ProbeResult) -> String {
    let p = crate::providers::get(provider)
        .map(|p| p.pop(&r.headers, &r.body))
        .unwrap_or_default();
    match p.get(..3) {
        Some(x) if x.bytes().all(|b| b.is_ascii_alphabetic()) => x.to_ascii_uppercase(),
        _ => String::new(),
    }
}

/// 鄰近節點的國家；`ms` 是量到的延遲。空的＝不明
pub fn near_country(pop: &str, subnet: &str, ms: Option<f64>) -> Option<&'static str> {
    let fast = |c: &str| ms.is_some_and(|m| m < floor_ms(c));
    if !pop.is_empty() {
        // 標頭有寫機房：寫台灣、寫很遠的地方，都跟「在鄰近國家」矛盾
        return country_of_pop(pop).filter(|c| !fast(c));
    }
    // 只知道從哪裡問的：延遲要像那個國家（太快、太慢都不像）
    country_of_subnet(subnet).filter(|c| !fast(c) && ms.is_some_and(|m| m <= floor_ms(c) * 2.0 + 45.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pop_comes_from_the_response_header() {
        let of = |v: &str| {
            let r = kuroshio_net::probe::ProbeResult {
                headers: [("x-amz-cf-pop".to_string(), v.to_string())].into_iter().collect(),
                ..Default::default()
            };
            pop_of("cloudfront", &r)
        };
        assert_eq!(of("NRT57-P2"), "NRT");
        assert_eq!(of("<b>"), "");
        assert_eq!(pop_of("other", &Default::default()), "");
    }

    #[test]
    fn country_by_pop_then_subnet_and_latency_wins() {
        let c = near_country;
        assert_eq!(c("NRT57-P2", "", Some(34.0)), Some("JP"));
        // 機房代碼比「從哪裡問的」可靠
        assert_eq!(c("HKG", "60.56.0.0/24", Some(22.0)), Some("HK"));
        assert_eq!(c("", "219.76.0.0/24", Some(22.0)), Some("HK"));
        assert_eq!(c("", "168.126.63.0/24", Some(38.0)), Some("KR"));
        // 延遲不可能是那裡：不明
        assert_eq!(c("SIN", "", Some(5.0)), None);
        assert_eq!(c("", "165.21.83.0/24", Some(4.0)), None);
        assert_eq!(c("", "219.76.0.0/24", Some(140.0)), None, "拿香港的網段問到的，實際在很遠的地方");
        // 標頭寫台灣或美國，卻判斷成鄰近：矛盾
        assert_eq!(c("TPE", "219.76.0.0/24", Some(30.0)), None);
        assert_eq!(c("LAX", "", Some(130.0)), None);
        // 什麼都不知道
        assert_eq!(c("", "", Some(40.0)), None);
        assert_eq!(c("", "192.0.2.0/24", Some(40.0)), None);
        assert_eq!(c("", "219.76.0.0/24", None), None);
        assert_eq!(c("ＮＲＴ", "", Some(34.0)), None, "標頭是不可信的文字");
    }
}
