// Broad read permit: the never-allow rule catches the counterexample.
permit(
  principal is Role,
  action == Action::"read",
  resource is Patient
);
