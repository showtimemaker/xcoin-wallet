use crate::error::CoreError;
use crate::transaction::estimate_transaction_size;

pub const SATOSHIS_PER_XID: u64 = 100_000_000;
pub const DUST_CHANGE_SAT: u64 = 10_000;
pub const COINBASE_MATURITY: u32 = 1_000;
pub const DEFAULT_MAX_FEE_XID: &str = "0.10000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Satoshis(pub u64);

impl Satoshis {
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Satoshis)
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Satoshis)
    }

    pub fn checked_mul(self, multiplier: u64) -> Option<Self> {
        self.0.checked_mul(multiplier).map(Satoshis)
    }

    pub fn to_xid_string(self) -> String {
        format!(
            "{}.{:08}",
            self.0 / SATOSHIS_PER_XID,
            self.0 % SATOSHIS_PER_XID
        )
    }
}

impl From<u64> for Satoshis {
    fn from(value: u64) -> Self {
        Satoshis(value)
    }
}

pub fn xid_to_satoshis(text: &str) -> Result<Satoshis, CoreError> {
    let text = text.trim();
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    if whole.is_empty() || fraction.len() > 8 || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(CoreError::Transaction(format!(
            "invalid XID amount: {text}"
        )));
    }
    if !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CoreError::Transaction(format!(
            "invalid XID amount: {text}"
        )));
    }
    let whole: u64 = whole
        .parse()
        .map_err(|_| CoreError::Transaction(format!("invalid XID amount: {text}")))?;
    let fraction = format!("{fraction:0<8}");
    let fraction: u64 = fraction.parse().unwrap_or(0);
    let satoshis = whole
        .checked_mul(SATOSHIS_PER_XID)
        .and_then(|value| value.checked_add(fraction))
        .ok_or_else(|| CoreError::Transaction(format!("XID amount overflow: {text}")))?;
    Ok(Satoshis(satoshis))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeRate {
    pub satoshis_per_kvb: u64,
}

impl FeeRate {
    pub fn sat_per_vb(sat_per_vb: u64) -> Self {
        FeeRate {
            satoshis_per_kvb: sat_per_vb.saturating_mul(1_000),
        }
    }

    pub fn from_xid_per_kvb(text: &str) -> Result<Self, CoreError> {
        let satoshis = xid_to_satoshis(text)?.0;
        Ok(FeeRate {
            satoshis_per_kvb: satoshis,
        })
    }
}

pub fn fee_for(input_count: usize, output_count: usize, fee_rate: FeeRate) -> Satoshis {
    let (_, vsize) = estimate_transaction_size(input_count, output_count);
    let numerator = fee_rate.satoshis_per_kvb as u128 * vsize as u128;
    let satoshis = ((numerator + 999) / 1_000) as u64;
    Satoshis(satoshis)
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub amount: Satoshis,
    pub script_pubkey: String,
    pub height: Option<u32>,
    pub confirmations: Option<u32>,
    pub coinbase: bool,
    pub kind: Option<String>,
}

pub fn classify_maturity(utxos: &[Utxo], tip_height: u32) -> (Vec<Utxo>, Vec<Utxo>) {
    let mut mature = Vec::new();
    let mut immature = Vec::new();
    for utxo in utxos.iter().cloned() {
        let confirmations = utxo.confirmations.unwrap_or_else(|| {
            utxo.height
                .map(|height| tip_height.saturating_sub(height).saturating_add(1))
                .unwrap_or(0)
        });
        if utxo.coinbase && confirmations < COINBASE_MATURITY {
            immature.push(utxo);
        } else {
            mature.push(utxo);
        }
    }
    (mature, immature)
}

#[derive(Clone, Debug)]
pub struct PaymentPart {
    pub inputs: Vec<Utxo>,
    pub payment: Satoshis,
    pub fee: Satoshis,
    pub change: Satoshis,
}

pub fn max_inputs() -> usize {
    let mut inputs = 0usize;
    while estimate_transaction_size(inputs + 1, 2).1 * 4 <= 400_000 {
        inputs += 1;
        if inputs >= 10_000 {
            break;
        }
    }
    inputs
}

pub fn plan_payment(
    mature: &[Utxo],
    amount: Satoshis,
    fee_rate: FeeRate,
) -> Result<Vec<PaymentPart>, CoreError> {
    let mut coins = mature.to_vec();
    coins.sort_by(|left, right| right.amount.cmp(&left.amount));
    let mut remaining = amount;
    let mut position = 0usize;
    let cap = max_inputs();
    let mut plan = Vec::new();
    while remaining.0 > 0 {
        let mut selected = Vec::new();
        let mut total = 0u64;
        for coin in coins[position..].iter().take(cap).cloned() {
            selected.push(coin.clone());
            total = total
                .checked_add(coin.amount.0)
                .ok_or_else(|| CoreError::Transaction("UTXO total overflow".to_string()))?;
            let mut fee = fee_for(selected.len(), 2, fee_rate);
            if total >= remaining.0.saturating_add(fee.0) {
                let change = total
                    .checked_sub(remaining.0)
                    .and_then(|value| value.checked_sub(fee.0))
                    .unwrap_or(0);
                let change = if change > 0 && change < DUST_CHANGE_SAT {
                    fee = Satoshis(fee.0 + change);
                    Satoshis(0)
                } else {
                    Satoshis(change)
                };
                plan.push(PaymentPart {
                    inputs: selected.clone(),
                    payment: remaining,
                    fee,
                    change,
                });
                return Ok(plan);
            }
        }
        if position + selected.len() >= coins.len() {
            return Err(CoreError::Transaction(format!(
                "insufficient spendable funds: have {} XID",
                Satoshis(total).to_xid_string()
            )));
        }
        let available_in_chunk = selected.len();
        if available_in_chunk == 0 {
            return Err(CoreError::Transaction(
                "insufficient spendable funds".to_string(),
            ));
        }
        let fee = fee_for(selected.len(), 2, fee_rate);
        let pay = total.checked_sub(fee.0).unwrap_or(0);
        let pay = if pay < DUST_CHANGE_SAT {
            return Err(CoreError::Transaction(
                "insufficient spendable funds for a consensus-sized output".to_string(),
            ));
        } else {
            Satoshis(pay)
        };
        plan.push(PaymentPart {
            inputs: selected.clone(),
            payment: pay,
            fee,
            change: Satoshis(0),
        });
        remaining = Satoshis(
            remaining
                .0
                .checked_sub(pay.0)
                .ok_or_else(|| CoreError::Transaction("payment underflow".to_string()))?,
        );
        position += selected.len();
    }
    Ok(plan)
}

pub fn plan_payment_fixed(
    mature: &[Utxo],
    amount: Satoshis,
    fixed_fee: Satoshis,
) -> Result<Vec<PaymentPart>, CoreError> {
    let mut coins = mature.to_vec();
    coins.sort_by(|left, right| right.amount.cmp(&left.amount));
    let mut selected = Vec::new();
    let mut total = 0u64;
    for coin in coins {
        selected.push(coin.clone());
        total = total
            .checked_add(coin.amount.0)
            .ok_or_else(|| CoreError::Transaction("UTXO total overflow".to_string()))?;
        let required = amount
            .0
            .checked_add(fixed_fee.0)
            .ok_or_else(|| CoreError::Transaction("fee total overflow".to_string()))?;
        if total >= required {
            let change = total
                .checked_sub(amount.0)
                .and_then(|value| value.checked_sub(fixed_fee.0))
                .unwrap_or(0);
            let change = if change > 0 && change < DUST_CHANGE_SAT {
                Satoshis(0)
            } else {
                Satoshis(change)
            };
            let fee = if change == Satoshis(0) && total - amount.0 < fixed_fee.0 {
                Satoshis(total - amount.0)
            } else {
                fixed_fee
            };
            return Ok(vec![PaymentPart {
                inputs: selected,
                payment: amount,
                fee,
                change,
            }]);
        }
    }
    Err(CoreError::Transaction(format!(
        "insufficient spendable funds: have {} XID",
        Satoshis(total).to_xid_string()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xid_conversion_is_exact() {
        assert_eq!(xid_to_satoshis("1.5").unwrap(), Satoshis(150_000_000));
        assert_eq!(Satoshis(150_000_000).to_xid_string(), "1.50000000");
    }

    #[test]
    fn fee_rounds_up() {
        let fee = fee_for(1, 2, FeeRate::sat_per_vb(1));
        assert!(fee.0 > 0);
    }
}
