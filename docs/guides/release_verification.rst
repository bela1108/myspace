Release Verification (Publish Check)
====================================

A Sigma rule package is often deployed to several endpoints at the same time - for
example a main site (主站) and a sub-site (分站) - and each endpoint maintains its
own field mappings and field dictionary. Rules can compile successfully on every
endpoint while only the main site actually satisfies the review prerequisites:

* every source field used by the rules is mapped to a target field that exists in the
  endpoint field catalogue;
* the processing pipeline applicability scope (name, allowed backends, mapping items
  and rule conditions) is recorded;
* external supplementary evidence (field dictionaries, schemas, sample logs, vendor
  documentation or manual attestations) is attached to the verified fields;
* the package is approved only after an explicit endpoint-by-endpoint check.

The sigma.release module provides this release gate. It converts every rule on a deep
copy per endpoint (the original rule package is never mutated), reuses the pipeline
field-mapping tracking, and produces a serializable verification record. The
sigma.release_check module exposes the same API under release-check aliases such as
ReleaseChecker, SiteEndpoint and verify_publish.

Endpoint verdicts
-----------------

Each EndpointVerificationReport has one of three statuses:

* passed (核查通过): all rules converted and every used field is verified via the
  field catalogue, an explicit attestation or linked external evidence;
* pending_review (留待复核): conversion succeeded but required inputs or
  verification evidence are missing, or some fields are only mapped but not yet
  verified. The endpoint is explicitly listed as awaiting review;
* failed (核查不通过): conversion errors, mapped targets absent from the field
  catalogue in strict mode, or a pipeline/backend applicability mismatch.

The aggregated ReleaseVerificationReport is approved only when all endpoints pass.
If any endpoint is pending the package status is pending_review; if any endpoint
failed it is rejected.

Basic two-endpoint check
-----------------------

.. code-block:: python

   from sigma.backends.test import TextQueryTestBackend
   from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
   from sigma.processing.transformations import FieldMappingTransformation
   from sigma.release import EndpointTarget, ExternalEvidence, verify_release

   main_pipeline = ProcessingPipeline(
       name="main-site-field-map",
       items=[ProcessingItem(
           FieldMappingTransformation({"User": "main_user", "Image": "main_image"}),
           identifier="main-field-map",
       )],
   )
   sub_pipeline = ProcessingPipeline(
       name="sub-site-field-map",
       items=[ProcessingItem(
           FieldMappingTransformation({"User": "sub_account", "Image": "sub_exe_path"}),
           identifier="sub-field-map",
       )],
   )

   report = verify_release(
       rules_yaml_or_collection,
       [
           EndpointTarget(
               name="main",
               label="主站",
               backend=TextQueryTestBackend(main_pipeline),
               field_mapping={"User": "main_user", "Image": "main_image"},
               known_fields=["main_user", "main_image", "CommandLine"],
               evidence=[
                   ExternalEvidence(
                       title="主站字段字典",
                       kind="field_dictionary",
                       reference="field-dictionaries/main.yaml",
                       fields=["User", "Image", "CommandLine"],
                   )
               ],
           ),
           EndpointTarget(
               name="sub",
               label="分站",
               backend=TextQueryTestBackend(sub_pipeline),
               field_mapping={"User": "sub_account", "Image": "sub_exe_path"},
               # No field catalogue / evidence yet -> explicitly pending review.
           ),
       ],
       package_name="myspace-rule-pack",
       package_version="1.4.0",
   )

   print(report.render_text())
   print(report.status)
   # "pending_review"
   print(report.endpoint("sub").missing_inputs)
   # ["external_evidence", "field_attestation", "field_catalog"]

   # Approval is gated on every endpoint:
   report.approve(approver="release-manager")
   # raises SigmaReleaseApprovalError while the sub-site is pending.

After the sub-site field dictionary is supplied through known_fields or evidence,
the same check reports approved and report.approve(approver=...) returns a signed
ReleaseApproval with per-endpoint decisions and a report digest. Use
report.approve(strict=False) to receive the non-approved decision record instead of
an exception.

Coverage records
----------------

Even when both endpoints convert the complete package, each endpoint report carries
its own CoverageReport:

* rule coverage: total / converted / failed rule ids and generated query counts;
* field coverage: distinct source fields, mapped fields, verified fields and the
  final target field names;
* per-rule RuleConversionRecord with the generated queries, source/target fields and
  applied processing item identifiers;
* per-field FieldCheck records with source to target mapping, mapping provenance
  (pipeline tracking, declared table or passthrough), using rule ids, linked
  evidence ids and issues.

The PipelineScope records the pipeline name and priority, allowed backends, every
field-mapping item with its mapping table and conditions, and the rule ids each item
was applied to.

Single backend convenience
--------------------------

Every sigma.conversion.base.Backend exposes release_check for a one-endpoint check;
the method alias verify_release is also available:

.. code-block:: python

   endpoint_report = backend.release_check(
       rules,
       endpoint_name="main",
       label="主站",
       known_fields=["main_user", "main_image"],
       evidence=[ExternalEvidence(title="field dictionary", reference="main.yaml")],
   )

Persistence and interchange
---------------------------

Reports are plain data and can be serialized for a release manifest:

.. code-block:: python

   report.write("release-report.json")   # or release-report.yaml
   payload = report.to_dict()
   json_text = report.to_json()
   yaml_text = report.to_yaml()

The JSON/YAML record contains the package reference, generated timestamp, per-endpoint
status labels in Chinese, coverage, field checks, pipeline scope, evidence and the
endpoint-by-endpoint approval decision.
