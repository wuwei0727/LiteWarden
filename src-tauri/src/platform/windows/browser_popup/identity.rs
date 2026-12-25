use litewarden_core::models::VaultIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    First,
    Middle,
    Last,
    Full,
    Phone,
    Email,
    Company,
    Street,
    Line2,
    Line3,
    City,
    State,
    Country,
    Zip,
}

impl Kind {
    pub fn detect(label: &str) -> Option<Self> {
        let key: String = label
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect();
        let key = key
            .trim_end_matches("必填")
            .trim_end_matches("required")
            .trim_end_matches("optional")
            .trim_end_matches("选填");
        Some(match key {
            "firstname" | "givenname" | "名" | "名字" => Self::First,
            "middlename" | "additionalname" | "中间名" => Self::Middle,
            "lastname" | "familyname" | "surname" | "姓" | "姓氏" => Self::Last,
            "fullname" | "name" | "姓名" | "真实姓名" | "收件人姓名" => Self::Full,
            "phone" | "phonenumber" | "mobile" | "mobilenumber" | "tel" | "telephone"
            | "手机号" | "手机号码" | "电话" | "联系电话" | "电话号码" => {
                Self::Phone
            }
            "email" | "emailaddress" | "邮箱" | "电子邮件" | "邮箱地址" | "电子邮箱"
            | "电子邮件地址" => Self::Email,
            "organization" | "company" | "companyname" | "公司" | "公司名称" | "单位名称" => {
                Self::Company
            }
            "address" | "address1" | "streetaddress" | "addressline1" | "地址" | "详细地址"
            | "街道地址" => Self::Street,
            "address2" | "addressline2" | "地址2" => Self::Line2,
            "address3" | "addressline3" | "地址3" => Self::Line3,
            "city" | "addresslevel2" | "城市" | "市" => Self::City,
            "state" | "province" | "stateprovince" | "addresslevel1" | "省份" | "省" => {
                Self::State
            }
            "country" | "countryname" | "国家" | "国家地区" => Self::Country,
            "zipcode" | "zip" | "postalcode" | "邮编" | "邮政编码" => Self::Zip,
            _ => return None,
        })
    }

    pub fn unique_in(self, fields: &[Self]) -> bool {
        fields.iter().filter(|&&k| k == self).count() == 1
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::First => "名",
            Self::Middle => "中间名",
            Self::Last => "姓",
            Self::Full => "姓名",
            Self::Phone => "电话",
            Self::Email => "邮箱",
            Self::Company => "公司",
            Self::Street => "地址",
            Self::Line2 => "地址 2",
            Self::Line3 => "地址 3",
            Self::City => "城市",
            Self::State => "省份",
            Self::Country => "国家",
            Self::Zip => "邮编",
        }
    }
    pub fn value(self, v: &VaultIdentity) -> Option<String> {
        let raw = match self {
            Self::Full => {
                let mut parts = [&v.first_name, &v.middle_name, &v.last_name]
                    .into_iter()
                    .filter_map(|s| s.as_deref().map(str::trim).filter(|x| !x.is_empty()))
                    .collect::<Vec<_>>();
                let han = parts
                    .iter()
                    .all(|s| s.chars().all(|c| ('一'..='鿿').contains(&c)));
                if han && v.last_name.is_some() && parts.len() > 1 {
                    parts.rotate_right(1);
                }
                return (!parts.is_empty()).then(|| parts.join(if han { "" } else { " " }));
            }
            Self::First => &v.first_name,
            Self::Last => &v.last_name,
            Self::Middle => &v.middle_name,
            Self::Phone => &v.phone,
            Self::Email => &v.email,
            Self::Company => &v.company,
            Self::Street => &v.address1,
            Self::Line2 => &v.address2,
            Self::Line3 => &v.address3,
            Self::City => &v.city,
            Self::State => &v.state,
            Self::Country => &v.country,
            Self::Zip => &v.postal_code,
        };
        raw.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_fields_are_skipped_even_when_one_is_empty() {
        let fields = [Kind::Email, Kind::First, Kind::Email, Kind::City];
        assert!(!Kind::Email.unique_in(&fields));
        assert!(Kind::First.unique_in(&fields));
        assert!(Kind::City.unique_in(&fields));
        assert!(!Kind::Phone.unique_in(&fields));
    }

    #[test]
    fn identity_parts_stay_separate() {
        assert_eq!(Kind::detect("Tel"), Some(Kind::Phone));
        assert_eq!(Kind::detect("Address line 1"), Some(Kind::Street));
        let v: VaultIdentity =
            serde_json::from_str(r#"{"firstName":"小明","lastName":"王","phone":"123"}"#).unwrap();
        assert_eq!(Kind::Full.value(&v).as_deref(), Some("王小明"));
        assert_eq!(
            Kind::detect("First Name *").unwrap().value(&v).as_deref(),
            Some("小明")
        );
        assert_eq!(Kind::detect("姓"), Some(Kind::Last));
        assert_eq!(Kind::Email.value(&v), None);
        for s in [
            "验证码",
            "手机验证码",
            "Phone or email",
            "username",
            "搜索地址",
            "护照号码",
            "密码",
        ] {
            assert_eq!(Kind::detect(s), None);
        }
    }
}
