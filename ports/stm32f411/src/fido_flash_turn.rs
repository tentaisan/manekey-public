
use manekey::frontend::ingress::IngressRequest;

pub fn turn(
    bound: Option<IngressRequest>,
    mut live: impl FnMut() -> bool,
    mut frontend: impl FnMut(),
    mut admit: impl FnMut(IngressRequest, &mut dyn FnMut()) -> bool,
    action: &mut dyn FnMut(),
) -> bool {
    let Some(bound) = bound else { return false };
    if !live() {
        return false;
    }
    frontend();
    live() && admit(bound, action)
}
