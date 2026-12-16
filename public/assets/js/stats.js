'use strict';

document.addEventListener('DOMContentLoaded', function () {
  var periodSelect = document.getElementById('ucostats-days');
  var customRow = document.getElementById('ucostats-custom-dates');
  var fromInput = document.getElementById('ucostats-from');
  var toInput = document.getElementById('ucostats-to');

  if (!periodSelect || !customRow) {
    return;
  }

  function syncCustomDates() {
    var isCustom = periodSelect.value === 'custom';
    customRow.classList.toggle('is-hidden', !isCustom);
    if (!isCustom) {
      if (fromInput) {
        fromInput.value = '';
      }
      if (toInput) {
        toInput.value = '';
      }
    }
  }

  periodSelect.addEventListener('change', syncCustomDates);
  syncCustomDates();
});
