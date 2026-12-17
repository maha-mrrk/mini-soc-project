
class IncidentResponseExecutor:

    def execute(self, incident, approve_containment=False):
        incident.status = "in_progress"

        for step in incident.steps:

            if step.phase == "containment" and not approve_containment:
                step.status = "pending"
                step.result = "Awaiting analyst approval. No action performed."

                incident.status = "awaiting_approval"
                incident.add_timeline_entry(
                    "Execution paused: containment requires analyst approval."
                )
                return incident

            # Simulation uniquement : aucune action réelle sur le système.
            step.status = "simulated"
            step.result = (
                f"SIMULATION ONLY: {step.action} - "
                "No real system modification performed."
            )

            incident.add_timeline_entry(
                f"Step {step.step_id} simulated: {step.action}"
            )

        incident.status = "simulated"
        incident.add_timeline_entry(
            "Playbook simulation completed."
        )

        return incident
