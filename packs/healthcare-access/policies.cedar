// Starting policy set: broad access. Tighten it until the never-allow rules pass.
permit(
  principal is Role,
  action == Action::"read",
  resource is Patient
);
permit(
  principal is Role,
  action == Action::"write",
  resource is Patient
);
